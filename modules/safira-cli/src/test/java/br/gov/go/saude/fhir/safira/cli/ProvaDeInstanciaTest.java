/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2025-2026 Estado de Goiás (SES-GO) e Universidade Federal de Goiás (UFG).
 */

package br.gov.go.saude.fhir.safira.cli;

import org.junit.jupiter.api.Test;
import org.springframework.boot.actuate.endpoint.web.WebEndpointResponse;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Prova de identidade da instância: HMAC-SHA256(chave = token, mensagem = desafio), em hex minúsculo. */
class ProvaDeInstanciaTest {

    private static final String TOKEN = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"; // gitleaks:allow vetor de teste
    private static final String DESAFIO = "0123456789abcdef0123456789abcdef";

    /** O vetor calculado aqui, direto no JCA, é o que a CLI hubsaude também calcula. */
    private static String hmac(String chave, String mensagem) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(chave.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return HexFormat.of().formatHex(mac.doFinal(mensagem.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void shouldGenerateRandomLowercaseHexOf32Bytes() {
        String primeiro = ProvaDeInstancia.aleatorio();

        assertThat(primeiro).matches("[0-9a-f]{64}");
        assertThat(ProvaDeInstancia.aleatorio()).isNotEqualTo(primeiro);
    }

    @Test
    void shouldComputeHmacSha256OfChallengeKeyedByToken() throws Exception {
        assertThat(ProvaDeInstancia.prova(TOKEN, DESAFIO)).isEqualTo(hmac(TOKEN, DESAFIO)).matches("[0-9a-f]{64}");
        assertThat(ProvaDeInstancia.confere(TOKEN, DESAFIO, hmac(TOKEN, DESAFIO))).isTrue();
        assertThat(ProvaDeInstancia.confere(TOKEN, DESAFIO, hmac(TOKEN, DESAFIO + "00"))).isFalse();
        assertThat(ProvaDeInstancia.confere(TOKEN, DESAFIO, null)).isFalse();
    }

    @Test
    void shouldAnswerChallengeWithProofAsJson() throws Exception {
        WebEndpointResponse<Map<String, String>> resposta = new EndpointDeInstancia(TOKEN).instancia(DESAFIO);

        assertThat(resposta.getStatus()).isEqualTo(200);
        assertThat(resposta.getBody()).containsExactly(Map.entry("prova", hmac(TOKEN, DESAFIO)));
    }

    @Test
    void shouldRefuseChallengeThatIsNotHexOf32To128Characters() {
        EndpointDeInstancia endpoint = new EndpointDeInstancia(TOKEN);

        for (String invalido : new String[] {null, "", "abc", "0123456789abcdef0123456789abcde",
                "0123456789abcdef0123456789abcdeg", "a".repeat(129), DESAFIO + " "}) {
            assertThat(endpoint.instancia(invalido).getStatus()).as("desafio '%s'", invalido).isEqualTo(400);
        }
        assertThat(endpoint.instancia("a".repeat(128)).getStatus()).isEqualTo(200);
        assertThat(endpoint.instancia(DESAFIO.toUpperCase()).getStatus()).isEqualTo(200);
    }
}
