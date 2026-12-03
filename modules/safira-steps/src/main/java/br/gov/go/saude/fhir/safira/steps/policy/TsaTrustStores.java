/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright 2025-2026 Estado de Goiás (SES-GO) e Universidade Federal de Goiás (UFG).
 */

package br.gov.go.saude.fhir.safira.steps.policy;

import br.gov.go.saude.fhir.safira.jades.adapter.CertificateVerifierFactory;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

/**
 * Resolve {@code tsaPolicies.policies[].trustStore.reference}: bundle PEM (ou DER) com as
 * âncoras de uma política TSA, separado do acervo ICP-Brasil do signatário.
 *
 * <p>Formatos da referência: {@code classpath:<recurso>}, {@code file:<caminho>} ou caminho
 * simples no sistema de arquivos. Um {@code file:} que seja URI válida (como a de
 * {@link Path#toUri()}, com {@code %20} e UTF-8 percent-encoded) é decodificado por
 * {@link Path#of(URI)}; fora disso (ex.: {@code file:/caminho com espaço}), o resto da string é o caminho.
 */
// DIVERGENCIA-IG D4: o IG não define o formato de trustStore.reference; adotado bundle PEM
public final class TsaTrustStores {

    private static final String CLASSPATH = "classpath:";
    private static final String FILE = "file:";

    private TsaTrustStores() {
    }

    /**
     * @throws IllegalArgumentException referência ausente, ilegível, sem certificados ou com certificado que o
     *                                  EU DSS não representa (erro de configuração da política)
     */
    public static List<X509Certificate> load(String reference) {
        if (reference == null || reference.isBlank()) {
            throw new IllegalArgumentException("Referência de trust store TSA ausente");
        }
        try (InputStream in = open(reference)) {
            Collection<? extends Certificate> parsed = CertificateFactory.getInstance("X.509")
                    .generateCertificates(in);
            List<X509Certificate> anchors = new ArrayList<>();
            for (Certificate certificate : parsed) {
                X509Certificate anchor = (X509Certificate) certificate;
                if (CertificateVerifierFactory.token(anchor).isEmpty()) {
                    throw new IllegalArgumentException("Trust store TSA com certificado não suportado pelo EU DSS"
                            + " (algoritmo " + anchor.getSigAlgOID() + "; subject: "
                            + anchor.getSubjectX500Principal().getName() + "): " + reference);
                }
                anchors.add(anchor);
            }
            if (anchors.isEmpty()) {
                throw new IllegalArgumentException("Trust store TSA sem certificados: " + reference);
            }
            return List.copyOf(anchors);
        } catch (IOException | CertificateException e) {
            throw new IllegalArgumentException("Trust store TSA ilegível: " + reference + " (" + e.getMessage() + ")", e);
        }
    }

    private static InputStream open(String reference) throws IOException {
        if (reference.startsWith(CLASSPATH)) {
            String resource = reference.substring(CLASSPATH.length()).replaceFirst("^/", "");
            InputStream in = Thread.currentThread().getContextClassLoader().getResourceAsStream(resource);
            if (in == null) {
                throw new IOException("recurso não encontrado no classpath");
            }
            return in;
        }
        return Files.newInputStream(reference.startsWith(FILE) ? fileReference(reference) : Path.of(reference));
    }

    /**
     * Cortar o {@code file:} e usar o resto como caminho deixaria {@code %20} e {@code %C3%A7} no nome
     * (ex.: {@code Application%20Support}); a URI é resolvida por {@link Path#of(URI)}, que decodifica.
     */
    private static Path fileReference(String reference) {
        try {
            URI uri = new URI(reference);
            if (!uri.isOpaque()) {
                return Path.of(uri);
            }
        } catch (URISyntaxException | IllegalArgumentException e) {
            // não é URI de arquivo do provedor padrão (espaço cru, autoridade, query...): caminho literal
        }
        return Path.of(reference.substring(FILE.length()));
    }
}
