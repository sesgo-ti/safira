/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2025-2026 Estado de Goiás (SES-GO) e Universidade Federal de Goiás (UFG).
 */

package br.gov.go.saude.fhir.safira.cli;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.regex.Pattern;

/**
 * Prova de que a porta é servida pela instância que {@code safira servidor iniciar} lançou, e não por
 * outro processo que tenha ocupado a porta: o pai gera um token aleatório, grava-o em
 * {@code servidor.token} e o entrega ao filho em {@link #VARIAVEL}; quem consulta envia um desafio novo
 * e só aceita a resposta {@code HMAC-SHA256(chave = token, mensagem = desafio)} em hex minúsculo.
 */
final class ProvaDeInstancia {

    /** Token entre o pai e o filho; fica fora da linha de comando, que outros usuários do SO podem ler. */
    static final String VARIAVEL = "SAFIRA_INSTANCIA_TOKEN";

    private static final String ALGORITMO = "HmacSHA256";
    private static final Pattern DESAFIO = Pattern.compile("[0-9a-fA-F]{32,128}");
    private static final SecureRandom ALEATORIO = new SecureRandom();

    private ProvaDeInstancia() {
    }

    /** 32 bytes aleatórios em hex minúsculo (64 caracteres): o token e os desafios. */
    static String aleatorio() {
        byte[] bytes = new byte[32];
        ALEATORIO.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    /** Desafio aceito: hex de 32 a 128 caracteres. */
    static boolean desafioValido(String desafio) {
        return desafio != null && DESAFIO.matcher(desafio).matches();
    }

    static String prova(String token, String desafio) {
        try {
            Mac mac = Mac.getInstance(ALGORITMO);
            mac.init(new SecretKeySpec(token.getBytes(StandardCharsets.UTF_8), ALGORITMO));
            return HexFormat.of().formatHex(mac.doFinal(desafio.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 indisponível na JVM", e);
        }
    }

    /** Comparação em tempo constante da prova recebida com a esperada. */
    static boolean confere(String token, String desafio, String recebida) {
        return recebida != null && MessageDigest.isEqual(prova(token, desafio).getBytes(StandardCharsets.UTF_8),
                recebida.getBytes(StandardCharsets.UTF_8));
    }
}
