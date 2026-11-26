/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2025-2026 Estado de Goiás (SES-GO) e Universidade Federal de Goiás (UFG).
 */

package br.gov.go.saude.fhir.safira.cli;

import br.gov.go.saude.fhir.safira.cli.GerenciadorDoServidor.FalhaDoServidor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Prontidão só com a prova da instância: um processo qualquer que responda 200 na readiness da porta
 * (sem o token) não é tomado pelo servidor.
 */
class ProntidaoDaInstanciaTest {

    @TempDir
    Path diretorio;

    @Test
    void shouldNotTakeImpostorAnsweringReadinessAsReady() throws Exception {
        try (Impostor impostor = new Impostor()) {
            assertThat(GerenciadorDoServidor.pronto(impostor.porta(), ProvaDeInstancia.aleatorio())).isFalse();
        }
    }

    @Test
    void shouldNotTakeAnyPortAsReadyWithoutToken() throws Exception {
        try (Impostor impostor = new Impostor()) {
            assertThat(GerenciadorDoServidor.pronto(impostor.porta(), null)).isFalse();
        }
    }

    @Test
    void shouldTimeOutWhenPortAnswersReadinessWithoutProvingInstance() throws Exception {
        Process filho = new ProcessBuilder(OS.WINDOWS.isCurrentOs() ? List.of("ping", "-n", "61", "127.0.0.1")
                : List.of("sleep", "60")).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        try (Impostor impostor = new Impostor()) {
            EstadoDoServidor estado = new EstadoDoServidor(Modo.SIMULACAO, filho.pid(), impostor.porta(),
                    Instant.now(), "java", Instant.now(), diretorio.resolve("servidor.log"));
            GerenciadorDoServidor gerenciador = new GerenciadorDoServidor(new PrintWriter(new StringWriter()));

            assertThatThrownBy(() -> gerenciador.esperarProntidao(filho, estado, diretorio, Duration.ofSeconds(1),
                    ProvaDeInstancia.aleatorio()))
                    .isInstanceOfSatisfying(FalhaDoServidor.class,
                            falha -> assertThat(falha.saida()).isEqualTo(CodigosDeSaida.INCONCLUSIVO))
                    .hasMessageContaining("respondeu à prontidão, mas não provou ser a instância");
            assertThat(filho.isAlive()).isFalse();
        } finally {
            filho.destroyForcibly();
        }
    }
}
