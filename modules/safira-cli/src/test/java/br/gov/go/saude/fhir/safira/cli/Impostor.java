/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2025-2026 Estado de Goiás (SES-GO) e Universidade Federal de Goiás (UFG).
 */

package br.gov.go.saude.fhir.safira.cli;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

/**
 * Outro processo na porta do servidor: responde 200 na prontidão e, no {@code /actuator/instancia}, uma
 * prova qualquer (sem conhecer o token).
 */
final class Impostor implements AutoCloseable {

    private final HttpServer servidor;

    Impostor() throws IOException {
        servidor = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        servidor.createContext(GerenciadorDoServidor.PRONTIDAO, troca -> responder(troca, "{\"status\":\"UP\"}"));
        servidor.createContext("/actuator/instancia", troca -> responder(troca, "{\"prova\":\"" + "ab".repeat(32) + "\"}"));
        servidor.start();
    }

    private static void responder(HttpExchange troca, String corpo) throws IOException {
        byte[] bytes = corpo.getBytes(StandardCharsets.UTF_8);
        troca.getResponseHeaders().set("Content-Type", "application/json");
        troca.sendResponseHeaders(200, bytes.length);
        try (OutputStream out = troca.getResponseBody()) {
            out.write(bytes);
        }
    }

    int porta() {
        return servidor.getAddress().getPort();
    }

    @Override
    public void close() {
        servidor.stop(0);
    }
}
