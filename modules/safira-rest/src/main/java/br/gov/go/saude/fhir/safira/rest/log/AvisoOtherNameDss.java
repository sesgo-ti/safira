/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2025-2026 Estado de Goiás (SES-GO) e Universidade Federal de Goiás (UFG).
 */

package br.gov.go.saude.fhir.safira.rest.log;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.turbo.TurboFilter;
import ch.qos.logback.core.spi.FilterReply;
import org.slf4j.ILoggerFactory;
import org.slf4j.LoggerFactory;
import org.slf4j.Marker;

/**
 * Rebaixa para DEBUG um único aviso do EU DSS, "Unable to load the alternative name. Reason : Invalid sequence
 * length!", de {@code CertificateExtensionsUtils}.
 *
 * <p>O DSS espera exatamente 2 itens em cada entrada de {@code X509Certificate#getSubjectAlternativeNames()}, mas o
 * JDK entrega o otherName com 4 (tipo, DER, type-id e valor), e o aviso sai para todo certificado ICP-Brasil, real ou
 * simulado, porque o CPF/CNPJ fica num otherName. Não indica SAN malformado: o DSS só deixa o otherName fora do
 * relatório dele, e o Safira lê o SAN por conta própria (perfil ICP-Brasil, que recusa SAN ilegível). Os demais
 * avisos do DSS, inclusive os outros motivos do mesmo método, seguem como estão.
 */
public final class AvisoOtherNameDss extends TurboFilter {

    static final String LOGGER = "eu.europa.esig.dss.spi.CertificateExtensionsUtils";
    static final String AVISO = "Unable to load the alternative name. Reason : Invalid sequence length!";
    private static final String DETALHE = " (otherName com 4 itens na lista do JDK: o EU DSS o omite do relatório"
            + " dele; o Safira lê o SAN por conta própria)";

    @Override
    public FilterReply decide(Marker marker, Logger logger, Level level, String format, Object[] params, Throwable t) {
        if (level == Level.WARN && AVISO.equals(format) && LOGGER.equals(logger.getName())) {
            logger.debug(AVISO + DETALHE);
            return FilterReply.DENY;
        }
        return FilterReply.NEUTRAL;
    }

    /**
     * Instala o filtro no logback da aplicação, uma vez por contexto de log; sem logback (outro backend do SLF4J),
     * não faz nada. Chamar depois da inicialização do log, que limpa os filtros.
     */
    public static void instalar() {
        ILoggerFactory fabrica = LoggerFactory.getILoggerFactory();
        if (!(fabrica instanceof LoggerContext contexto)
                || contexto.getTurboFilterList().stream().anyMatch(AvisoOtherNameDss.class::isInstance)) {
            return;
        }
        AvisoOtherNameDss filtro = new AvisoOtherNameDss();
        filtro.setName(AvisoOtherNameDss.class.getSimpleName());
        filtro.setContext(contexto);
        filtro.start();
        contexto.addTurboFilter(filtro);
    }
}
