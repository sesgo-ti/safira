/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2025-2026 Estado de Goiás (SES-GO) e Universidade Federal de Goiás (UFG).
 */

package br.gov.go.saude.fhir.safira.engine.domain.signing;

import br.gov.go.saude.fhir.safira.engine.domain.fhir.Bundle;
import br.gov.go.saude.fhir.safira.engine.domain.json.JsonValue.JsonObject;
import br.gov.go.saude.fhir.safira.engine.domain.fhir.Provenance;
import br.gov.go.saude.fhir.safira.engine.domain.fhir.Signature;
import br.gov.go.saude.fhir.safira.engine.config.SafiraOperationalConfigProperties;
import br.gov.go.saude.fhir.safira.engine.domain.CryptoMaterial;
import br.gov.go.saude.fhir.safira.engine.domain.StepContext;
import br.gov.go.saude.fhir.safira.engine.domain.TimestampStrategy;

import lombok.Builder;
import lombok.Singular;
import lombok.ToString;
import lombok.Value;

import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

@Value
@Builder(toBuilder = true)
public class SigningContext implements StepContext {
    Bundle bundle;
    /** Bundle recebido, sem perda (tokens numéricos preservados) — base da canonicalização 0.2.0. */
    JsonObject bundleJson;
    /** Provenance recebido, sem perda — origem da cópia assinada. */
    JsonObject provenanceJson;
    Provenance provenance;
    CryptoMaterial cryptoMaterial;
    /**
     * Nomes dos campos recebidos em {@code signerCryptoMaterial} no corpo da API (vazio quando o material não vem
     * de JSON): distinguem campo ausente de campo fora de string e apontam os nomes não reconhecidos.
     */
    @Singular("cryptoMaterialField")
    List<String> cryptoMaterialFields;
    List<String> rawCertificateChain;
    Long referenceTimestamp;
    TimestampStrategy strategy;
    String policyIdentifierUri;
    /** Fora do {@code toString()}: contém credenciais operacionais (ex.: senha da TSA). */
    @ToString.Exclude
    SafiraOperationalConfigProperties operationalConfig;

    @ToString.Exclude
    PrivateKey privateKey;
    X509Certificate[] certificateChain;
    Instant signingTime;

    Signature signature;
    /** Resultado final (Signature + cópia do Provenance assinada) da política 0.2.0. */
    SigningResult signingResult;

    @Singular("attribute")
    Map<String, Object> attributes;

    public Optional<PrivateKey> getPrivateKey() {
        return Optional.ofNullable(privateKey);
    }

    public Optional<X509Certificate[]> getCertificateChain() {
        return Optional.ofNullable(certificateChain);
    }

    public Optional<X509Certificate> getSignerCertificate() {
        X509Certificate[] chain = this.certificateChain;

        if (chain == null || chain.length == 0) {
            return Optional.empty();
        }

        // The signer certificate is typically the first one in the chain
        return Optional.of(chain[0]);
    }

    public SigningContext addCertificate(X509Certificate cert) {
        X509Certificate[] newChain;

        if (this.certificateChain == null) {
            newChain = new X509Certificate[]{cert};
        } else {
            newChain = new X509Certificate[this.certificateChain.length + 1];
            System.arraycopy(this.certificateChain, 0, newChain, 0, this.certificateChain.length);
            newChain[this.certificateChain.length] = cert;
        }

        return this.toBuilder()
                .certificateChain(newChain)
                .build();
    }

    @Override
    @SuppressWarnings("unchecked")
    public <T> Optional<T> getAttribute(String key, Class<T> type) {
        Object value = attributes.get(key);
        if (type.isInstance(value)) {
            return Optional.of((T) value);
        }
        return Optional.empty();
    }
}