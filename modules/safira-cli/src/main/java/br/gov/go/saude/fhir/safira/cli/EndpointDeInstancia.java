/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2025-2026 Estado de Goiás (SES-GO) e Universidade Federal de Goiás (UFG).
 */

package br.gov.go.saude.fhir.safira.cli;

import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.web.WebEndpointResponse;
import org.jspecify.annotations.Nullable;

import java.util.Map;

/**
 * {@code GET /actuator/instancia?desafio=<hex>} do servidor local: responde a {@link ProvaDeInstancia}
 * para o token recebido do pai. Só é registrado quando o token existe.
 */
@Endpoint(id = EndpointDeInstancia.ID)
final class EndpointDeInstancia {

    static final String ID = "instancia";

    private final String token;

    EndpointDeInstancia(String token) {
        this.token = token;
    }

    // desafio anulável: ausente cai no mesmo 400 do inválido, em vez do 400 genérico do Actuator
    @ReadOperation(produces = "application/json")
    public WebEndpointResponse<Map<String, String>> instancia(@Nullable String desafio) {
        if (!ProvaDeInstancia.desafioValido(desafio)) {
            return new WebEndpointResponse<>(Map.of("erro", "desafio deve ser hex de 32 a 128 caracteres"),
                    WebEndpointResponse.STATUS_BAD_REQUEST);
        }
        return new WebEndpointResponse<>(Map.of("prova", ProvaDeInstancia.prova(token, desafio)));
    }
}
