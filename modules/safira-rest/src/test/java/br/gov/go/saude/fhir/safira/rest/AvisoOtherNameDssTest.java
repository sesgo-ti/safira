/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2025-2026 Estado de Goiás (SES-GO) e Universidade Federal de Goiás (UFG).
 */

package br.gov.go.saude.fhir.safira.rest;

import br.gov.go.saude.fhir.safira.rest.log.AvisoOtherNameDss;
import br.gov.go.saude.fhir.safira.testkit.PkiIcpSimulada;
import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.CertificateExtensionsUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.boot.test.context.SpringBootTest;

import java.security.cert.X509Certificate;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

/**
 * O EU DSS espera listas de 2 itens em {@code X509Certificate#getSubjectAlternativeNames()}; o JDK entrega o otherName
 * com 4 (tipo, DER, type-id e valor) e o DSS registraria um WARN a cada certificado ICP-Brasil (CPF/CNPJ no otherName),
 * real ou simulado. O Safira lê o SAN por conta própria.
 */
@SpringBootTest
class AvisoOtherNameDssTest {

    private static final String AVISO = "Unable to load the alternative name. Reason : Invalid sequence length!";

    private final Logger dss = (Logger) LoggerFactory.getLogger(CertificateExtensionsUtils.class);
    private final ListAppender<ILoggingEvent> eventos = new ListAppender<>();
    private Level nivelOriginal;

    @BeforeEach
    void capturar() {
        nivelOriginal = dss.getLevel();
        dss.setLevel(Level.DEBUG);
        eventos.start();
        dss.addAppender(eventos);
    }

    @AfterEach
    void soltar() {
        dss.detachAppender(eventos);
        dss.setLevel(nivelOriginal);
    }

    private List<ILoggingEvent> eventos(Level nivel) {
        return eventos.list.stream().filter(evento -> evento.getLevel() == nivel).toList();
    }

    @Test
    void shouldReturnFourEntriesForIcpBrasilOtherNameOnThisJdk() throws Exception {
        X509Certificate signatario = PkiIcpSimulada.criar().signatario();

        List<?> otherName = signatario.getSubjectAlternativeNames().stream()
                .filter(nome -> Integer.valueOf(0).equals(nome.get(0)))
                .findFirst().orElseThrow();

        // SAN bem formado: o próprio JDK decodifica type-id e valor (DOC-ICP-04: nascimento + CPF + zeros)
        assertThat(otherName).hasSize(4);
        assertThat(otherName.get(2)).isEqualTo("2.16.76.1.3.1");
        assertThat((String) otherName.get(3)).startsWith("01011990" + PkiIcpSimulada.CPF);
    }

    @Test
    void shouldDowngradeDssOtherNameWarningToDebug() throws Exception {
        CertificateToken signatario = new CertificateToken(PkiIcpSimulada.criar().signatario());

        CertificateExtensionsUtils.getSubjectAlternativeNames(signatario);

        assertThat(eventos(Level.WARN)).extracting(ILoggingEvent::getFormattedMessage).doesNotContain(AVISO);
        assertThat(eventos(Level.DEBUG)).extracting(ILoggingEvent::getFormattedMessage)
                .anySatisfy(mensagem -> assertThat(mensagem).startsWith(AVISO).contains("otherName com 4 itens"));
    }

    @Test
    void shouldKeepOtherDssWarningsAboutAlternativeNames() {
        dss.warn("Unable to load the alternative name. Reason : Invalid encoding!");
        dss.warn("Unable to extract SubjectAlternativeNames");

        assertThat(eventos(Level.WARN)).extracting(ILoggingEvent::getFormattedMessage).containsExactly(
                "Unable to load the alternative name. Reason : Invalid encoding!",
                "Unable to extract SubjectAlternativeNames");
    }

    @Test
    void shouldKeepSameSentenceAsWarningWhenItComesFromAnotherLogger() {
        Logger outro = (Logger) LoggerFactory.getLogger("br.gov.go.saude.fhir.safira.rest.OutroLogger");
        ListAppender<ILoggingEvent> doOutro = new ListAppender<>();
        doOutro.start();
        outro.addAppender(doOutro);
        try {
            outro.warn(AVISO);
        } finally {
            outro.detachAppender(doOutro);
        }

        assertThat(doOutro.list).extracting(ILoggingEvent::getLevel, ILoggingEvent::getFormattedMessage)
                .containsExactly(tuple(Level.WARN, AVISO));
    }

    @Test
    void shouldNotTouchSameSentenceAtInfoOrError() {
        dss.info(AVISO);
        dss.error(AVISO);

        assertThat(eventos.list).extracting(ILoggingEvent::getLevel).containsExactly(Level.INFO, Level.ERROR);
    }

    @Test
    void shouldKeepSingleFilterWhenInstalledTwice() {
        LoggerContext contexto = (LoggerContext) LoggerFactory.getILoggerFactory();

        AvisoOtherNameDss.instalar();
        AvisoOtherNameDss.instalar();

        assertThat(contexto.getTurboFilterList()).filteredOn(AvisoOtherNameDss.class::isInstance).hasSize(1);
    }
}
