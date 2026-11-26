/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2025-2026 Estado de Goiás (SES-GO) e Universidade Federal de Goiás (UFG).
 */

package br.gov.go.saude.fhir.safira.cli;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;

/**
 * Estado de um servidor local em {@code <base>/<modo>/servidor.properties}: PID, porta, modo, instante de
 * início e executável do processo (identidade do PID, contra reuso) e caminho do log; ao lado, o token da
 * {@link ProvaDeInstancia} em {@code servidor.token}. O diretório é 0700 e os arquivos 0600 (POSIX); a
 * gravação é atômica.
 *
 * @param inicioDoProcesso instante de início do processo segundo o SO (nulo = desconhecido)
 * @param comando          executável do processo segundo o SO, ex. o {@code java} (nulo = desconhecido)
 * @param iniciadoEm       instante em que a CLI subiu o servidor (nulo = desconhecido)
 * @param log              arquivo de log do servidor (nulo = desconhecido)
 */
record EstadoDoServidor(Modo modo, long pid, int porta, Instant inicioDoProcesso, String comando, Instant iniciadoEm,
                        Path log) {

    static final String ARQUIVO = "servidor.properties";
    static final String LOG = "servidor.log";
    static final String TOKEN = "servidor.token";
    static final String TRAVA = "operacao.lock";

    private static final Set<PosixFilePermission> DIRETORIO = PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> PRIVADO = PosixFilePermissions.fromString("rw-------");

    /** Diretório do estado do modo dentro da base, criado com permissões restritas. */
    static Path diretorio(Path base, Modo modo) {
        Path dir = base.toAbsolutePath().normalize().resolve(modo.nome());
        try {
            if (!Files.isDirectory(base)) {
                Files.createDirectories(base);
                restringir(base, DIRETORIO);
            }
            Files.createDirectories(dir);
            restringir(dir, DIRETORIO);
        } catch (IOException e) {
            throw new FalhaDeUso("Não foi possível criar o diretório de estado " + dir + ": " + e.getMessage());
        }
        return dir;
    }

    /** Arquivo de estado presente, mas ilegível (truncado, lixo, campos inválidos). */
    static final class Ilegivel extends RuntimeException {

        Ilegivel(Path arquivo) {
            super("Estado do servidor ilegível em " + arquivo);
        }
    }

    /** Estado gravado em {@code dir}, se houver. */
    static Optional<EstadoDoServidor> ler(Path dir) {
        Path arquivo = dir.resolve(ARQUIVO);
        if (!Files.isRegularFile(arquivo)) {
            return Optional.empty();
        }
        Properties propriedades = new Properties();
        try (InputStream in = Files.newInputStream(arquivo)) {
            propriedades.load(in);
            Modo modo = new Modo.Conversor().convert(obrigatoria(propriedades, "modo"));
            return Optional.of(new EstadoDoServidor(modo, Long.parseLong(obrigatoria(propriedades, "pid")),
                    Integer.parseInt(obrigatoria(propriedades, "porta")), instante(propriedades, "inicioDoProcesso"),
                    propriedades.getProperty("comando"), instante(propriedades, "iniciadoEm"),
                    propriedades.getProperty("log") != null ? Path.of(propriedades.getProperty("log")) : null));
        } catch (IOException | RuntimeException e) {
            throw new Ilegivel(arquivo);
        }
    }

    private static String obrigatoria(Properties propriedades, String nome) {
        return Objects.requireNonNull(propriedades.getProperty(nome), nome);
    }

    private static Instant instante(Properties propriedades, String nome) {
        String valor = propriedades.getProperty(nome);
        try {
            return valor != null ? Instant.parse(valor) : null;
        } catch (DateTimeException e) {
            return null;
        }
    }

    /** Grava atomicamente (temporário 0600 + move) em {@code dir}. */
    void gravar(Path dir) {
        Properties propriedades = new Properties();
        propriedades.setProperty("modo", modo.nome());
        propriedades.setProperty("pid", String.valueOf(pid));
        propriedades.setProperty("porta", String.valueOf(porta));
        if (inicioDoProcesso != null) {
            propriedades.setProperty("inicioDoProcesso", inicioDoProcesso.toString());
        }
        if (comando != null) {
            propriedades.setProperty("comando", comando);
        }
        if (iniciadoEm != null) {
            propriedades.setProperty("iniciadoEm", iniciadoEm.toString());
        }
        if (log != null) {
            propriedades.setProperty("log", log.toString());
        }
        ByteArrayOutputStream conteudo = new ByteArrayOutputStream();
        try {
            propriedades.store(conteudo, "Servidor local do Safira (safira servidor)");
            gravarAtomico(dir.resolve(ARQUIVO), conteudo.toByteArray());
        } catch (IOException e) {
            throw new UncheckedIOException("Não foi possível gravar o estado do servidor em " + dir, e);
        }
    }

    /** Grava o token da {@link ProvaDeInstancia} em {@code dir} (0600, atômico). */
    static void gravarToken(Path dir, String token) {
        try {
            gravarAtomico(dir.resolve(TOKEN), token.getBytes(StandardCharsets.US_ASCII));
        } catch (IOException e) {
            throw new UncheckedIOException("Não foi possível gravar o token do servidor em " + dir, e);
        }
    }

    /** Token gravado em {@code dir}; ausente ou ilegível = vazio (nenhuma prova será aceita). */
    static Optional<String> lerToken(Path dir) {
        try {
            String token = Files.readString(dir.resolve(TOKEN), StandardCharsets.US_ASCII).strip();
            return token.isEmpty() ? Optional.empty() : Optional.of(token);
        } catch (IOException | UncheckedIOException e) {
            return Optional.empty();
        }
    }

    /** Temporário 0600 + move: quem lê nunca vê o arquivo pela metade. */
    private static void gravarAtomico(Path destino, byte[] conteudo) throws IOException {
        Path temporario = destino.resolveSibling(destino.getFileName() + ".tmp");
        criarPrivado(temporario);
        try (OutputStream out = Files.newOutputStream(temporario, StandardOpenOption.TRUNCATE_EXISTING)) {
            out.write(conteudo);
        }
        try {
            Files.move(temporario, destino, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(temporario, destino, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /** Remove o estado e o token. */
    static void remover(Path dir) {
        try {
            Files.deleteIfExists(dir.resolve(ARQUIVO));
            Files.deleteIfExists(dir.resolve(TOKEN));
        } catch (IOException e) {
            throw new UncheckedIOException("Não foi possível remover o estado do servidor em " + dir, e);
        }
    }

    /**
     * O processo do estado, se vivo e com identidade confirmada ({@link #identidadeConfirmada}). Identidade
     * desconhecida conta como NÃO confirmada: um PID reaproveitado por outro processo nunca é tomado pelo
     * servidor.
     */
    Optional<ProcessHandle> processo() {
        return vivo().filter(processo -> identidadeConfirmada(processo.info().startInstant(),
                processo.info().command(), processo.info().arguments()));
    }

    /** O processo com o PID do estado, se vivo, sem conferir a identidade. */
    Optional<ProcessHandle> vivo() {
        return ProcessHandle.of(pid).filter(ProcessHandle::isAlive);
    }

    /**
     * Identidade do processo segundo o SO: mesmo instante de início (ao segundo) gravado na partida e, além
     * dele, os argumentos ({@code servidor executar --modo <modo>}) ou, quando o JDK não os fornece, o mesmo
     * executável gravado. Os argumentos vêm primeiro porque sob emulação (Rosetta, QEMU) o SO informa o
     * emulador como executável; o Windows nunca os fornece e o Linux os omite quando a linha de comando passa
     * do limite lido de {@code /proc} (a {@code commandLine()} truncada não é usada). Argumentos de outro
     * comando reprovam mesmo com o executável igual; sem início, ou sem argumentos e sem executável que
     * confira, não é confirmada.
     */
    boolean identidadeConfirmada(Optional<Instant> inicio, Optional<String> executavel, Optional<String[]> argumentos) {
        return inicioDoProcesso != null
                && inicio.map(instante -> instante.truncatedTo(ChronoUnit.SECONDS))
                        .filter(inicioDoProcesso.truncatedTo(ChronoUnit.SECONDS)::equals).isPresent()
                && argumentos.map(List::of).map(this::comandoDoServidor)
                        .orElseGet(() -> comando != null && executavel.filter(comando::equals).isPresent());
    }

    /** Os argumentos contêm {@code servidor executar} e {@code --modo <modo>}. */
    private boolean comandoDoServidor(List<String> argumentos) {
        return Collections.indexOfSubList(argumentos, List.of("servidor", "executar")) >= 0
                && Collections.indexOfSubList(argumentos, List.of("--modo", modo.nome())) >= 0;
    }

    /** Cria (ou recria vazio) um arquivo 0600. */
    static void criarPrivado(Path arquivo) throws IOException {
        Files.deleteIfExists(arquivo);
        try {
            Files.createFile(arquivo, PosixFilePermissions.asFileAttribute(PRIVADO));
        } catch (UnsupportedOperationException e) {
            Files.createFile(arquivo);
        }
    }

    /** Cria o arquivo 0600 se não existir (nunca recria: a trava pode estar em uso). */
    private static void criarSeAusente(Path arquivo) throws IOException {
        try {
            Files.createFile(arquivo, PosixFilePermissions.asFileAttribute(PRIVADO));
        } catch (FileAlreadyExistsException e) {
            // já existe: mantém
        } catch (UnsupportedOperationException e) {
            if (!Files.exists(arquivo)) {
                Files.createFile(arquivo);
            }
        }
    }

    private static void restringir(Path caminho, Set<PosixFilePermission> permissoes) throws IOException {
        try {
            Files.setPosixFilePermissions(caminho, permissoes);
        } catch (UnsupportedOperationException e) {
            // sem POSIX (ex.: Windows): vale a ACL herdada do diretório do usuário
        }
    }

    /**
     * Trava exclusiva das operações que mudam o estado de {@code dir} (iniciar, parar, limpeza de órfão).
     * Vazio = outra operação em andamento.
     */
    static Optional<Trava> travar(Path dir) {
        try {
            criarSeAusente(dir.resolve(TRAVA));
            FileChannel canal = FileChannel.open(dir.resolve(TRAVA), StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            try {
                FileLock trava = canal.tryLock();
                if (trava == null) {
                    canal.close();
                    return Optional.empty();
                }
                return Optional.of(new Trava(canal));
            } catch (OverlappingFileLockException e) {
                canal.close();
                return Optional.empty();
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Não foi possível travar " + dir.resolve(TRAVA), e);
        }
    }

    /** Trava em posse desta operação; liberada ao fechar. */
    record Trava(FileChannel canal) implements AutoCloseable {

        @Override
        public void close() {
            try {
                canal.close();
            } catch (IOException e) {
                // fechar o canal libera a trava; nada a fazer
            }
        }
    }
}
