/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2025-2026 Estado de Goiás (SES-GO) e Universidade Federal de Goiás (UFG).
 */

package br.gov.go.saude.fhir.safira.cli;

import br.gov.go.saude.fhir.safira.cli.Cli.Resultado;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Properties;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * {@code safira servidor iniciar|parar|status} com processo real no modo simulação (sem rede): estado em
 * diretório temporário, PKI temporária e porta livre em loopback.
 */
class ServidorTest {

    @TempDir
    Path diretorio;

    private Path estado;
    private Path pki;
    private int porta;
    private final List<Long> pids = new ArrayList<>();

    @BeforeEach
    void preparar() {
        estado = diretorio.resolve("estado");
        pki = diretorio.resolve("pki");
        porta = portaLivre();
    }

    @AfterEach
    void encerrar() {
        Cli.executar("servidor", "parar", "--modo", "simulacao", "--estado-dir", estado.toString());
        List<ProcessHandle> restantes = new ArrayList<>(servidoresFilhos());
        pids.forEach(pid -> ProcessHandle.of(pid).ifPresent(restantes::add));
        restantes.forEach(ProcessHandle::destroyForcibly);
        // no Windows o diretório temporário só pode ser apagado depois que o filho soltar o log
        restantes.forEach(processo -> await().atMost(Duration.ofSeconds(15)).until(() -> !processo.isAlive()));
    }

    /**
     * Descendentes vivos deste processo de teste que rodam o mesmo {@code java} (os servidores): o executável
     * o SO informa nos três sistemas, os argumentos não (Windows; Linux com classpath longo).
     */
    private static List<ProcessHandle> servidoresFilhos() {
        String java = ProcessHandle.current().info().command().orElseThrow();
        return ProcessHandle.current().descendants().filter(ProcessHandle::isAlive)
                .filter(filho -> filho.info().command().filter(java::equals).isPresent())
                .toList();
    }

    /** Processo vivo alheio ao Safira (outro executável), por 60 s. */
    private static Process processoAlheio() throws IOException {
        List<String> comando = OS.WINDOWS.isCurrentOs()
                ? List.of("ping", "-n", "61", "127.0.0.1")
                : List.of("sleep", "60");
        return new ProcessBuilder(comando).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .start();
    }

    private Resultado iniciar(String... extras) {
        List<String> argumentos = new ArrayList<>(List.of("servidor", "iniciar", "--modo", "simulacao",
                "--estado-dir", estado.toString(), "--pki-dir", pki.toString(), "--porta", String.valueOf(porta)));
        argumentos.addAll(List.of(extras));
        if (!argumentos.contains("--ociosidade")) {
            // rede de segurança: um filho que escape da limpeza termina sozinho
            argumentos.addAll(List.of("--ociosidade", "5m"));
        }
        Resultado resultado = Cli.executar(argumentos.toArray(String[]::new));
        Matcher pid = Pattern.compile("\"pid\":(\\d+)|PID (\\d+)").matcher(resultado.out() + resultado.err());
        if (pid.find()) {
            pids.add(Long.parseLong(pid.group(1) != null ? pid.group(1) : pid.group(2)));
        }
        return resultado;
    }

    private Resultado status() {
        return Cli.executar("servidor", "status", "--modo", "simulacao", "--estado-dir", estado.toString());
    }

    private Path arquivoDeEstado() {
        return estado.resolve("simulacao").resolve("servidor.properties");
    }

    private Path arquivoDoToken() {
        return estado.resolve("simulacao").resolve("servidor.token");
    }

    @Test
    void shouldStartSimulationServerAndReportReady() throws Exception {
        Resultado resultado = iniciar();

        assertThat(resultado.saida()).isZero();
        JsonNode json = resultado.json();
        assertThat(json.get("estado").asText()).isEqualTo("UP");
        assertThat(json.get("porta").asInt()).isEqualTo(porta);
        assertThat(json.get("url").asText()).isEqualTo("http://127.0.0.1:" + porta);
        assertThat(ProcessHandle.of(json.get("pid").asLong()).map(ProcessHandle::isAlive)).contains(true);
        assertThat(prontidao()).isEqualTo(200);
        Optional<InetAddress> externo = enderecoNaoLoopback();
        if (externo.isPresent()) {
            try (Socket socket = new Socket()) {
                assertThatThrownBy(() -> socket.connect(new InetSocketAddress(externo.get(), porta), 2000))
                        .isInstanceOf(IOException.class);
            }
        }
        assertThat(resultado.err()).contains("SIMULAÇÃO");
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void shouldRestrictStateFilesToOwnerOnPosix() throws IOException {
        assertThat(iniciar().saida()).isZero();

        assertThat(Files.getPosixFilePermissions(estado.resolve("simulacao")))
                .isEqualTo(PosixFilePermissions.fromString("rwx------"));
        assertThat(Files.getPosixFilePermissions(arquivoDeEstado()))
                .isEqualTo(PosixFilePermissions.fromString("rw-------"));
        assertThat(Files.getPosixFilePermissions(estado.resolve("simulacao").resolve("operacao.lock")))
                .isEqualTo(PosixFilePermissions.fromString("rw-------"));
        assertThat(Files.getPosixFilePermissions(estado.resolve("simulacao").resolve("servidor.log")))
                .isEqualTo(PosixFilePermissions.fromString("rw-------"));
        assertThat(Files.getPosixFilePermissions(arquivoDoToken()))
                .isEqualTo(PosixFilePermissions.fromString("rw-------"));
    }

    @Test
    void shouldProveInstanceWithHmacOfChallengeKeyedByToken() throws Exception {
        assertThat(iniciar().saida()).isZero();
        String token = Files.readString(arquivoDoToken());
        String desafio = ProvaDeInstancia.aleatorio();

        HttpResponse<String> resposta = get("/actuator/instancia?desafio=" + desafio);

        assertThat(token).matches("[0-9a-f]{64}");
        assertThat(resposta.statusCode()).isEqualTo(200);
        assertThat(resposta.headers().firstValue("Content-Type")).hasValueSatisfying(
                tipo -> assertThat(tipo).startsWith("application/json"));
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(token.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        assertThat(new ObjectMapper().readTree(resposta.body()).get("prova").asText())
                .isEqualTo(HexFormat.of().formatHex(mac.doFinal(desafio.getBytes(StandardCharsets.UTF_8))));
        assertThat(get("/actuator/instancia?desafio=xyz").statusCode()).isEqualTo(400);
        assertThat(get("/actuator/instancia").statusCode()).isEqualTo(400);
        assertThat(String.join(" ", GerenciadorDoServidor.comando(new GerenciadorDoServidor.Partida(Modo.SIMULACAO,
                estado.resolve("simulacao"), porta, pki, null, Duration.ofSeconds(30), null)))).doesNotContain(token);
        assertThat(Files.readString(estado.resolve("simulacao").resolve("servidor.log"))).doesNotContain(token);
    }

    @Test
    void shouldNotExposeInstanceEndpointWhenChildHasNoToken() throws Exception {
        Path dir = EstadoDoServidor.diretorio(estado, Modo.SIMULACAO);
        ProcessBuilder construtor = new ProcessBuilder(GerenciadorDoServidor.comando(new GerenciadorDoServidor.Partida(
                Modo.SIMULACAO, dir, porta, pki, null, Duration.ofSeconds(30), Duration.ofMinutes(5))))
                .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD);
        construtor.environment().remove(ProvaDeInstancia.VARIAVEL);
        pids.add(construtor.start().pid());

        await().atMost(Duration.ofSeconds(60)).ignoreExceptions().until(() -> prontidao() == 200);

        assertThat(get("/actuator/instancia?desafio=" + ProvaDeInstancia.aleatorio()).statusCode()).isEqualTo(404);
    }

    @Test
    void shouldReportDownWhenPortAnswersReadinessWithoutProvingInstance() throws Exception {
        assertThat(iniciar().saida()).isZero();
        try (Impostor impostor = new Impostor()) {
            EstadoDoServidor gravado = EstadoDoServidor.ler(estado.resolve("simulacao")).orElseThrow();
            new EstadoDoServidor(gravado.modo(), gravado.pid(), impostor.porta(), gravado.inicioDoProcesso(),
                    gravado.comando(), gravado.iniciadoEm(), gravado.log()).gravar(estado.resolve("simulacao"));

            assertThat(status().json().get("estado").asText()).isEqualTo("DOWN");
        }
    }

    @Test
    void shouldReportDownWhenTokenDoesNotMatchServer() throws Exception {
        assertThat(iniciar().saida()).isZero();

        Files.writeString(arquivoDoToken(), ProvaDeInstancia.aleatorio());

        assertThat(status().json().get("estado").asText()).isEqualTo("DOWN");
    }

    @Test
    void shouldKeepActuatorOnLoopbackServerWhenConfigSetsManagementPort() throws Exception {
        int gerencia = portaLivre();
        Path config = Cli.escrever(diretorio.resolve("extra.yml"), "management:\n  server:\n    port: " + gerencia + "\n");

        Resultado resultado = iniciar("--config", config.toString());

        assertThat(resultado.saida()).isZero();
        assertThat(prontidao()).isEqualTo(200);
        try (Socket socket = new Socket()) {
            assertThatThrownBy(() -> socket.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), gerencia), 2000))
                    .isInstanceOf(IOException.class);
        }
    }

    @Test
    void shouldExposeOnlyHealthEvenWhenConfigOpensAllActuatorEndpoints() throws Exception {
        Path config = Cli.escrever(diretorio.resolve("exposto.yml"), """
                management:
                  endpoints:
                    web:
                      exposure:
                        include: "*"
                  endpoint:
                    env:
                      enabled: true
                      show-values: always
                """);

        Resultado resultado = iniciar("--config", config.toString());

        assertThat(resultado.saida()).isZero();
        assertThat(prontidao()).isEqualTo(200);
        assertThat(statusHttp("/actuator/env")).isEqualTo(404);
        assertThat(statusHttp("/actuator/beans")).isEqualTo(404);
        assertThat(statusHttp("/actuator/configprops")).isEqualTo(404);
    }

    @Test
    void shouldRefuseNonWebApplicationTypeAtStartup() throws Exception {
        Path config = Cli.escrever(diretorio.resolve("sem-web.yml"), "spring:\n  main:\n    web-application-type: none\n");
        Instant inicio = Instant.now();

        Resultado resultado = iniciar("--config", config.toString(), "--timeout", "30");

        assertThat(resultado.saida()).isEqualTo(CodigosDeSaida.USO);
        assertThat(resultado.err()).contains("web-application-type");
        assertThat(Duration.between(inicio, Instant.now())).isLessThan(Duration.ofSeconds(25));
        await().atMost(Duration.ofSeconds(15)).until(() -> servidoresFilhos().isEmpty());
    }

    @Test
    void shouldReportStartupFailureWithoutStackTrace() throws Exception {
        Path config = Cli.escrever(diretorio.resolve("gerencia.yml"), "management:\n  server:\n    address: 0.0.0.0\n");

        Resultado resultado = iniciar("--config", config.toString());

        assertThat(resultado.saida()).isEqualTo(CodigosDeSaida.USO);
        assertThat(resultado.err()).contains("terminou durante a partida").contains("servidor.log")
                .doesNotContain("\tat ").doesNotContain("Exception");
        assertThat(arquivoDoToken()).doesNotExist();
    }

    @Test
    void shouldReportStatusAsJson() {
        long pid = iniciar().json().get("pid").asLong();

        Resultado resultado = status();
        Resultado agregado = Cli.executar("servidor", "status", "--estado-dir", estado.toString());

        assertThat(resultado.saida()).isZero();
        JsonNode json = resultado.json();
        assertThat(json.get("modo").asText()).isEqualTo("simulacao");
        assertThat(json.get("estado").asText()).isEqualTo("UP");
        assertThat(json.get("pid").asLong()).isEqualTo(pid);
        assertThat(json.get("porta").asInt()).isEqualTo(porta);
        assertThat(agregado.saida()).isZero();
        assertThat(agregado.json().get("servidores").findValuesAsText("modo")).containsExactly("icpbrasil", "simulacao");
        assertThat(agregado.json().get("servidores").findValuesAsText("estado")).containsExactly("PARADO", "UP");
    }

    @Test
    void shouldRefuseSecondServerInSameMode() {
        long pid = iniciar().json().get("pid").asLong();

        Resultado segundo = Cli.executar("servidor", "iniciar", "--modo", "simulacao", "--estado-dir", estado.toString(),
                "--pki-dir", pki.toString(), "--porta", String.valueOf(portaLivre()));

        assertThat(segundo.saida()).isEqualTo(CodigosDeSaida.USO);
        assertThat(segundo.err()).contains("já está em execução").contains("PID " + pid);
        assertThat(ProcessHandle.of(pid).map(ProcessHandle::isAlive)).contains(true);
        assertThat(status().json().get("pid").asLong()).isEqualTo(pid);
    }

    @Test
    void shouldStopServerAndCleanState() {
        long pid = iniciar().json().get("pid").asLong();

        Resultado resultado = Cli.executar("servidor", "parar", "--modo", "simulacao", "--estado-dir", estado.toString());

        assertThat(resultado.saida()).isZero();
        assertThat(resultado.json().get("estado").asText()).isEqualTo("PARADO");
        assertThat(ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false)).isFalse();
        assertThat(arquivoDeEstado()).doesNotExist();
        assertThat(arquivoDoToken()).doesNotExist();
        assertThat(status().json().get("estado").asText()).isEqualTo("PARADO");
    }

    @Test
    void shouldCleanOrphanStateWhenProcessIsDead() throws Exception {
        Process encerrado = new ProcessBuilder(ProcessHandle.current().info().command().orElseThrow(), "-version")
                .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        encerrado.waitFor();
        Files.createDirectories(arquivoDeEstado().getParent());
        Properties orfao = new Properties();
        orfao.setProperty("pid", String.valueOf(encerrado.pid()));
        orfao.setProperty("porta", String.valueOf(porta));
        orfao.setProperty("modo", "simulacao");
        try (OutputStream saida = Files.newOutputStream(arquivoDeEstado())) {
            orfao.store(saida, null);
        }
        Files.writeString(arquivoDoToken(), ProvaDeInstancia.aleatorio());

        Resultado resultado = status();
        Resultado parar = Cli.executar("servidor", "parar", "--modo", "simulacao", "--estado-dir", estado.toString());

        assertThat(resultado.saida()).isZero();
        assertThat(resultado.json().get("estado").asText()).isEqualTo("PARADO");
        assertThat(resultado.err()).contains("órfão");
        assertThat(arquivoDeEstado()).doesNotExist();
        assertThat(arquivoDoToken()).doesNotExist();
        assertThat(parar.saida()).isZero();
    }

    @Test
    void shouldDiscardCorruptedStateAsOrphanWithoutKillingAnyProcess() throws Exception {
        Process alheio = processoAlheio();
        try {
            Files.createDirectories(arquivoDeEstado().getParent());
            List<Resultado> resultados = new ArrayList<>();
            for (String comando : List.of("status", "parar", "iniciar")) {
                // ilegível: pid de um processo vivo, mas modo e porta corrompidos
                Files.writeString(arquivoDeEstado(), "pid=" + alheio.pid() + "\nmodo=\u0000lixo\nporta=abc\n");
                resultados.add(switch (comando) {
                    case "status" -> status();
                    case "parar" -> Cli.executar("servidor", "parar", "--modo", "simulacao", "--estado-dir",
                            estado.toString());
                    default -> iniciar();
                });
                assertThat(alheio.isAlive()).isTrue();
            }

            assertThat(resultados).allSatisfy(resultado -> {
                assertThat(resultado.saida()).isZero();
                assertThat(resultado.err()).contains("AVISO").contains("ilegível").contains("removido");
            });
            assertThat(resultados.get(0).json().get("estado").asText()).isEqualTo("PARADO");
            assertThat(resultados.get(2).json().get("estado").asText()).isEqualTo("UP");
        } finally {
            alheio.destroyForcibly();
        }
    }

    @Test
    void shouldNotKillReusedPidWhenProcessStartIsUnknown() throws Exception {
        Process alheio = processoAlheio();
        try {
            gravarEstado(alheio.pid(), null);

            Resultado parar = Cli.executar("servidor", "parar", "--modo", "simulacao", "--estado-dir", estado.toString());

            assertThat(parar.saida()).isZero();
            assertThat(parar.err()).contains("órfão").contains("não foi encerrado");
            assertThat(alheio.isAlive()).isTrue();
            assertThat(arquivoDeEstado()).doesNotExist();
        } finally {
            alheio.destroyForcibly();
        }
    }

    @Test
    void shouldNotKillProcessWhoseCommandIsNotTheServer() throws Exception {
        Process alheio = processoAlheio();
        try {
            gravarEstado(alheio.pid(), alheio.info().startInstant().orElseThrow());

            Resultado parar = Cli.executar("servidor", "parar", "--modo", "simulacao", "--estado-dir", estado.toString());
            Resultado segundo = iniciar();

            assertThat(parar.saida()).isZero();
            assertThat(parar.err()).contains("não foi encerrado");
            assertThat(alheio.isAlive()).isTrue();
            assertThat(segundo.saida()).isZero();
        } finally {
            alheio.destroyForcibly();
        }
    }

    private void gravarEstado(long pid, Instant inicio) throws IOException {
        Files.createDirectories(arquivoDeEstado().getParent());
        Properties gravado = new Properties();
        gravado.setProperty("pid", String.valueOf(pid));
        gravado.setProperty("porta", String.valueOf(porta));
        gravado.setProperty("modo", "simulacao");
        if (inicio != null) {
            gravado.setProperty("inicioDoProcesso", inicio.toString());
        }
        try (OutputStream saida = Files.newOutputStream(arquivoDeEstado())) {
            gravado.store(saida, null);
        }
    }

    @Test
    void shouldKillChildWhenStateCannotBeWritten() throws Exception {
        // o temporário da gravação atômica é um diretório não vazio: gravar o estado falha depois do fork
        Files.createDirectories(estado.resolve("simulacao").resolve("servidor.properties.tmp").resolve("bloqueio"));

        Resultado resultado = iniciar();

        assertThat(resultado.saida()).isEqualTo(CodigosDeSaida.ERRO_INTERNO);
        assertThat(resultado.err()).contains("processo encerrado");
        await().atMost(Duration.ofSeconds(15)).until(() -> servidoresFilhos().isEmpty());
        assertThat(arquivoDeEstado()).doesNotExist();
    }

    @Test
    void shouldKillChildWhenReadinessTimesOut() {
        Resultado resultado = iniciar("--timeout", "1");

        assertThat(resultado.saida()).isEqualTo(CodigosDeSaida.INCONCLUSIVO);
        assertThat(resultado.err()).contains("não ficou pronto");
        assertThat(pids).hasSize(1);
        await().atMost(Duration.ofSeconds(15))
                .until(() -> !ProcessHandle.of(pids.getFirst()).map(ProcessHandle::isAlive).orElse(false));
        assertThat(arquivoDeEstado()).doesNotExist();
        assertThat(arquivoDoToken()).doesNotExist();
    }

    @Test
    void shouldStopServerAfterIdleTimeout() {
        long pid = iniciar("--ociosidade", "2s").json().get("pid").asLong();

        await().atMost(Duration.ofSeconds(30))
                .until(() -> !ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false));

        assertThat(status().json().get("estado").asText()).isEqualTo("PARADO");
        assertThat(arquivoDeEstado()).doesNotExist();
    }

    private HttpResponse<String> get(String caminho) throws Exception {
        try (HttpClient cliente = HttpClient.newHttpClient()) {
            return cliente.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + porta + caminho)).build(),
                    HttpResponse.BodyHandlers.ofString());
        }
    }

    private int statusHttp(String caminho) throws Exception {
        try (HttpClient cliente = HttpClient.newHttpClient()) {
            return cliente.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + porta + caminho)).build(),
                    HttpResponse.BodyHandlers.discarding()).statusCode();
        }
    }

    private int prontidao() throws Exception {
        try (HttpClient cliente = HttpClient.newHttpClient()) {
            return cliente.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + porta
                    + "/actuator/health/readiness")).build(), HttpResponse.BodyHandlers.discarding()).statusCode();
        }
    }

    /** Um endereço IPv4 da máquina fora do loopback (ausente em máquinas sem interface de rede ativa). */
    private static Optional<InetAddress> enderecoNaoLoopback() throws SocketException {
        return NetworkInterface.networkInterfaces().filter(ServidorTest::ativa)
                .flatMap(NetworkInterface::inetAddresses)
                .filter(endereco -> endereco instanceof Inet4Address && !endereco.isLoopbackAddress()
                        && !endereco.isLinkLocalAddress())
                .findFirst();
    }

    private static boolean ativa(NetworkInterface interfaceDeRede) {
        try {
            return interfaceDeRede.isUp() && !interfaceDeRede.isLoopback();
        } catch (SocketException e) {
            return false;
        }
    }

    static int portaLivre() {
        try (ServerSocket socket = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
            return socket.getLocalPort();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
