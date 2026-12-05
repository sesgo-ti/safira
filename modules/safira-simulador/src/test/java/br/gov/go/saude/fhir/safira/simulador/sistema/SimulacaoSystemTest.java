/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2025-2026 Estado de Goiás (SES-GO) e Universidade Federal de Goiás (UFG).
 */

package br.gov.go.saude.fhir.safira.simulador.sistema;

import br.gov.go.saude.fhir.safira.rest.service.JadesSigningSystemTest;
import br.gov.go.saude.fhir.safira.rest.service.SignAndValidateSystemTest;
import br.gov.go.saude.fhir.safira.simulador.GeradorPkiSimulada;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Sistema no modo simulação (application-simulador.yml): PKI gerada pelo {@link GeradorPkiSimulada}, LCRs locais e
 * nenhum acesso ao acervo do ITI — mesmo pipeline da política 0.2.0, só a confiança muda.
 */
@ActiveProfiles("simulador")
@SpringBootTest
class SimulacaoSystemTest {

    @Autowired
    WebApplicationContext webApplicationContext;

    private MockMvc mockMvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @DynamicPropertySource
    static void simulacao(DynamicPropertyRegistry registry) {
        SimulacaoPki.ambiente().forEach((nome, valor) -> registry.add(nome, () -> valor));
    }

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.webAppContextSetup(webApplicationContext).build();
    }

    private MvcResult enviar(String path, String body) throws Exception {
        return mockMvc.perform(post(path).contentType(MediaType.APPLICATION_JSON).content(body)).andReturn();
    }

    private JsonNode json(MvcResult result) throws Exception {
        return mapper.readTree(result.getResponse().getContentAsString(StandardCharsets.UTF_8));
    }

    private static String code(JsonNode outcome) {
        return outcome.get("issue").get(0).get("details").get("coding").get(0).get("code").asText();
    }

    @Test
    void shouldReportReadinessUpWhenSimulationProfileIsActive() throws Exception {
        MvcResult result = mockMvc.perform(get("/actuator/health/readiness")).andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(json(result).get("status").asText()).isEqualTo("UP");
    }

    @Test
    void shouldSignAndValidateWhenSignerIsSimulated() throws Exception {
        MvcResult signed = enviar("/assinar", SimulacaoPki.signingBody(SimulacaoPki.PKI.signatario(),
                GeradorPkiSimulada.ALIAS_SIGNATARIO, Instant.now().getEpochSecond()));
        assertThat(signed.getResponse().getStatus()).isEqualTo(200);
        JsonNode response = json(signed);

        MvcResult validated = enviar("/validar", SignAndValidateSystemTest.validationBody(
                response.get("signature").toString(), JadesSigningSystemTest.example("bundle.json"),
                response.get("provenance").toString()));

        assertThat(validated.getResponse().getStatus()).isEqualTo(200);
        assertThat(code(json(validated))).isEqualTo("VALIDATION.SUCCESS");
        assertThat(response.get("signature").get("who").get("identifier").get("value").asText())
                .isEqualTo(GeradorPkiSimulada.CPF_PADRAO);
    }

    private static final String NIL = "urn:uuid:00000000-0000-0000-0000-000000000000";

    /** Corpo válido de {@code /assinar} com o PKCS#12 do signatário simulado, alterado por {@code alteracao}. */
    private String corpo(Consumer<ObjectNode> alteracao) throws Exception {
        ObjectNode corpo = (ObjectNode) mapper.readTree(SimulacaoPki.signingBody(SimulacaoPki.PKI.signatario(),
                GeradorPkiSimulada.ALIAS_SIGNATARIO, Instant.now().getEpochSecond()));
        alteracao.accept(corpo);
        return mapper.writeValueAsString(corpo);
    }

    private static ObjectNode material(ObjectNode corpo) {
        return (ObjectNode) corpo.get("signerCryptoMaterial");
    }

    private static void semConteudo(ObjectNode corpo) {
        material(corpo).remove("contentBase64");
    }

    /** Com o conteúdo do material ausente, os demais erros mantêm a precedência (mesmos códigos da versão anterior). */
    static Stream<Arguments> erroAnteriorComMaterialIncompleto() {
        return Stream.of(
                Arguments.of("política desconhecida", (Consumer<ObjectNode>) c ->
                        c.put("policyIdentifierUri", "https://exemplo.invalid/politica/9.9.9"), "POLICY.VERSION-UNSUPPORTED"),
                Arguments.of("strategy inválida", (Consumer<ObjectNode>) c -> c.put("strategy", "xyz"),
                        "CONFIG.INVALID-STRATEGY"),
                Arguments.of("timestamp fora da janela", (Consumer<ObjectNode>) c -> c.put("referenceTimestamp", 1),
                        "FORMAT.INVALID-TIMESTAMP"),
                Arguments.of("senha ausente", (Consumer<ObjectNode>) c -> material(c).remove("password"),
                        "CONFIG.MISSING-PARAMETER"),
                Arguments.of("UUID nulo no target", (Consumer<ObjectNode>) c ->
                        ((ObjectNode) c.get("provenance").get("target").get(0)).put("reference", NIL),
                        "FORMAT.PROVENANCE-TARGET-INVALID"),
                Arguments.of("UUID nulo no fullUrl", (Consumer<ObjectNode>) c ->
                        ((ObjectNode) c.get("bundle").get("entry").get(0)).put("fullUrl", NIL), "FORMAT.BUNDLE-MALFORMED"),
                Arguments.of("cadeia vazia", (Consumer<ObjectNode>) c -> c.putArray("certificateChain"),
                        "CERT.CHAIN-INCOMPLETE"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("erroAnteriorComMaterialIncompleto")
    void shouldKeepPrecedenceOfOtherErrorsWhenPkcs12ContentIsMissing(String caso, Consumer<ObjectNode> erro,
                                                                       String codigo) throws Exception {
        MvcResult result = enviar("/assinar", corpo(erro.andThen(SimulacaoSystemTest::semConteudo)));

        assertThat(result.getResponse().getStatus()).isEqualTo(422);
        JsonNode outcome = json(result);
        assertThat(code(outcome)).isEqualTo(codigo);
        assertThat(outcome.get("issue").get(0).get("diagnostics").asText()).doesNotContain("contentBase64");
    }

    @Test
    void shouldReturnMissingParameterNamingFieldWhenPkcs12ContentHasWrongName() throws Exception {
        MvcResult result = enviar("/assinar", corpo(c -> {
            ObjectNode material = material(c);
            material.set("content", material.remove("contentBase64"));
        }));

        assertThat(result.getResponse().getStatus()).isEqualTo(422);
        JsonNode outcome = json(result);
        assertThat(code(outcome)).isEqualTo("CONFIG.MISSING-PARAMETER");
        assertThat(outcome.get("issue").get(0).get("diagnostics").asText()).isEqualTo("signerCryptoMaterial.contentBase64"
                + " ausente: informe o PKCS#12 em Base64 nesse campo (campos de PKCS12: type, contentBase64, password,"
                + " alias; não reconhecido: content).");
    }

    @Test
    void shouldReturnBase64InvalidWhenPkcs12ContentIsNotString() throws Exception {
        MvcResult result = enviar("/assinar", corpo(c -> material(c).put("contentBase64", 42)));

        assertThat(result.getResponse().getStatus()).isEqualTo(422);
        JsonNode outcome = json(result);
        assertThat(code(outcome)).isEqualTo("FORMAT.BASE64-INVALID");
        assertThat(outcome.get("issue").get(0).get("diagnostics").asText()).isEqualTo("signerCryptoMaterial.contentBase64"
                + " deve ser uma string: informe o PKCS#12 em Base64 nesse campo (campos de PKCS12: type, contentBase64,"
                + " password, alias).");
    }

    @Test
    void shouldReturnMissingParameterNamingFieldWhenPemKeyHasWrongName() throws Exception {
        MvcResult result = enviar("/assinar", corpo(c -> c.putObject("signerCryptoMaterial")
                .put("type", "PEM").put("privateKey", "cGVt")));

        assertThat(result.getResponse().getStatus()).isEqualTo(422);
        JsonNode outcome = json(result);
        assertThat(code(outcome)).isEqualTo("CONFIG.MISSING-PARAMETER");
        assertThat(outcome.get("issue").get(0).get("diagnostics").asText()).isEqualTo("signerCryptoMaterial.privateKeyBase64"
                + " ausente: informe a chave privada PEM em Base64 nesse campo (campos de PEM: type, privateKeyBase64,"
                + " password; não reconhecido: privateKey).");
    }

    @Test
    void shouldRejectSigningWhenSimulatedSignerIsRevoked() throws Exception {
        MvcResult result = enviar("/assinar", SimulacaoPki.signingBody(SimulacaoPki.PKI.revogado(),
                GeradorPkiSimulada.ALIAS_REVOGADO, Instant.now().getEpochSecond()));

        assertThat(result.getResponse().getStatus()).isEqualTo(422);
        assertThat(code(json(result))).isEqualTo("CERT.REVOKED");
    }
}
