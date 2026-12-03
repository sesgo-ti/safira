/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2025-2026 Estado de Goiás (SES-GO) e Universidade Federal de Goiás (UFG).
 */

package br.gov.go.saude.fhir.safira.rest;

import br.gov.go.saude.fhir.safira.rest.api.SignatureController;
import br.gov.go.saude.fhir.safira.rest.log.AvisoOtherNameDss;
import br.gov.go.saude.fhir.safira.rest.service.SigningService;
import br.gov.go.saude.fhir.safira.rest.service.ValidationService;
import br.gov.go.saude.fhir.safira.rest.service.VersionsService;
import br.gov.go.saude.fhir.safira.steps.config.SafiraStepsAutoConfiguration;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;

/**
 * Registra a API REST do Safira (controller e serviços) na aplicação que inclui esta biblioteca.
 * A fonte de confiança e o filtro de destino de rede vêm da aplicação. Com logback, rebaixa para DEBUG o aviso do
 * EU DSS sobre o otherName do SAN ({@link AvisoOtherNameDss}).
 */
@AutoConfiguration(after = SafiraStepsAutoConfiguration.class)
@Import({SignatureController.class, SigningService.class, ValidationService.class, VersionsService.class})
public class SafiraRestAutoConfiguration {

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "ch.qos.logback.classic.LoggerContext")
    static class LogbackConfiguration {

        /** Depois da inicialização do log pelo Spring Boot, que limpa os filtros do logback. */
        @Bean
        SmartInitializingSingleton avisoOtherNameDss() {
            return AvisoOtherNameDss::instalar;
        }
    }
}
