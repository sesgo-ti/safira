# Trust Store ICP-Brasil

O Safira delega toda a gestão do acervo de certificados ICP-Brasil para uma
biblioteca externa, [`icpbrasil-truststore`](https://github.com/sesgo-ti/icpbrasil-truststore)
(`br.gov.go.saude:icpbrasil-truststore-autoconfigure`). Este documento explica o que
ela faz, o que o Safira configura dela, e onde buscar mais detalhes.

## O que o acervo contém (e o que não contém)

A ICP-Brasil é organizada em hierarquia: no topo, a AC-Raiz (mantida pelo ITI);
abaixo, várias **Autoridades Certificadoras (ACs) credenciadas**, que são quem
efetivamente emite certificados para pessoas e empresas.

A lib baixa, do repositório oficial do ITI, **apenas os certificados dessas ACs**:
a AC-Raiz e as ACs credenciadas (pouco mais de uma centena de certificados,
não milhões; o acervo de amostra dos testes da lib tem 159). Ela **não**
baixa certificados de pessoas/empresas individuais. Esse acervo serve como âncora de
confiança: ao validar a assinatura de alguém, a pipeline do Safira monta a cadeia de
certificados do signatário até uma dessas ACs e confere se ela está nesse acervo
oficial. Sem isso, não há como distinguir uma cadeia legítima de uma forjada.

## Papel dentro do Safira

A lib baixa, guarda em cache e atualiza o acervo. O `safira-app` a liga aos steps
por uma porta de confiança (`FonteDeConfianca`), implementada por
`FonteDeConfiancaIcpBrasil` sobre o material da lib (`TrustMaterialSource`): raízes
e ACs intermediárias do acervo. Os steps de `safira-steps` não usam a lib
diretamente.

Cadeia, revogação (OCSP/CRL) e carimbo do tempo são decididos pelo EU DSS, com as
raízes do acervo como âncoras e as ACs do acervo junto com o `x5c` para montar a
cadeia (sem AIA). A política de download da lib
(`icpbrasil-truststore.download-policy.*`) também filtra os destinos que o DSS
consulta. O Safira não implementa download nem cache do acervo: isso é
responsabilidade da lib.

### Modos `icpbrasil` e `simulacao`

| Modo | Fonte de confiança | Rede |
|---|---|---|
| `icpbrasil` (`safira-app`, CLI e `safira servidor` no modo `icpbrasil`) | acervo ICP-Brasil da lib | exige: download do acervo e OCSP/CRL |
| `simulacao` (`safira-simulador`, CLI e `safira servidor` no modo `simulacao`) | PKI simulada (`FonteDeConfiancaSimulada`), **sem validade jurídica ICP-Brasil** | não usa: funciona offline |

O modo `simulacao` não usa o acervo ICP-Brasil nem a lib. Veja
[Modo simulação](../README.md#modo-simulação).

## O que o Safira configura

Apenas uma property é de fato obrigatória: `filesystem.base-dir` (sem default na
lib, por design; veja "Por que sem default" abaixo). `storage.type` já é
`filesystem` por padrão na própria lib (`TrustStoreConfig.StorageConfig.type`); o
`application.yml` do Safira o declara explicitamente só por clareza, não porque
seja necessário:

```yaml
icpbrasil-truststore:
  storage:
    type: filesystem
  filesystem:
    base-dir: ${SAFIRA_TRUSTSTORE_DIR:/var/safira/icpbrasil-truststore}
```

`base-dir` é o diretório onde a lib guarda o acervo baixado (o `.zip` do ITI, o hash
e a confirmação da última sincronização). É um cache do pacote oficial, não
uma extração de certificados individuais. **O valor acima é o escolhido pelo Safira**
(pensando em produção), não um default da lib: veja "Para desenvolvimento local"
abaixo antes de rodar localmente.

Todas as demais properties (URLs do ITI, TTL de cache, timeouts, retries, política
de download, intervalo de sincronização) têm defaults adequados na própria lib e
normalmente não precisam ser tocadas: consulte o
[README da `icpbrasil-truststore`](https://github.com/sesgo-ti/icpbrasil-truststore#readme)
se precisar ajustar algum deles (por exemplo, para usar armazenamento S3 em vez de
filesystem, ou mudar o intervalo de atualização).

### Por que sem default

Na **lib**, `filesystem.base-dir` é, deliberadamente, a única property sem valor
padrão: é um caminho em disco, e um default "chutado" por quem a mantém poderia
escrever em lugar errado dependendo do ambiente de deploy (permissões, containers
read-only, disco sem espaço). Ela prefere falhar alto e claro na inicialização, com
uma mensagem apontando exatamente a property faltante, a silenciosamente escrever
num lugar que ninguém escolheu.

Quem escolhe um valor é cada aplicação consumidora: o **Safira** optou por
`/var/safira/icpbrasil-truststore` no `application.yml` versionado, pensando num
ambiente de produção típico, mas isso não é "o default da lib". É só o valor que o
Safira decidiu usar quando ninguém sobrescreve `SAFIRA_TRUSTSTORE_DIR`.

## Atualização automática

Um agendador (`TrustStoreScheduler`) verifica periodicamente (default: a cada 2h,
`icpbrasil-truststore.refresh-interval-hours`) se o ITI publicou uma nova versão do
acervo, relevante quando uma AC é descredenciada, uma nova é credenciada, ou a
própria AC-Raiz é rotacionada. Isso é sobre a **idade do acervo de ACs em si**, não
sobre o certificado individual de quem assina um documento: a validade e a
revogação do certificado do signatário são verificadas a cada assinatura/validação,
não por um monitoramento contínuo.

O agendador roda no `safira-app` e no `safira servidor` (modo `icpbrasil`). Em
`safira assinar` e `safira validar` ele fica desligado: o acervo é sincronizado com
o ITI a cada execução.

## Observabilidade

A auto-configuração da lib **pode** expor um health indicator (`trustStoreCache`)
em `/actuator/health`, com os estados `VALID`/`CRITICAL`/`EXPIRED`/`UNAVAILABLE`,
condicionado a `org.springframework.boot.actuate.health.HealthIndicator`
(`HealthConfiguration` da lib é `@ConditionalOnClass(HealthIndicator.class)`).

**Essa classe não existe no Actuator do Spring Boot 4**, a versão que o Safira usa
(o pacote `org.springframework.boot.actuate.health` foi removido/reestruturado;
conferido inspecionando o jar `spring-boot-actuator:4.0.7` diretamente). Isso
significa que simplesmente adicionar `spring-boot-starter-actuator` ao
`modules/safira-rest/pom.xml` **não ativa** esse indicator como numa aplicação
Spring Boot 3: a introspecção do bean tentaria carregar
`TrustStoreCacheHealthIndicator`, que implementa uma interface inexistente no
classpath, e derruba o contexto na subida. Hoje, com a versão 0.0.1 da lib, não há
como observar o estado detalhado do acervo (`VALID`/`CRITICAL`/`EXPIRED`/
`UNAVAILABLE`) via HTTP. Por isso o `application.yml` deixa o `trustStoreCache` de
fora.

No lugar dele, o Safira registra o indicador próprio `fonteDeConfianca`
(`FonteDeConfiancaHealthIndicator`, no `safira-rest`). O grupo readiness do
`application.yml` o inclui:

```yaml
management:
  endpoint:
    health:
      group:
        readiness:
          include: readinessState,fonteDeConfianca
```

| Estado | Quando |
|---|---|
| `DOWN` | sem acervo vigente, inclusive acervo sem raiz que o EU DSS consiga usar |
| `UP` | acervo vigente; detalhes `geracao`, `raizes`, `intermediarias` e `ignorados` |

Assim, `GET /actuator/health/readiness` só responde `UP` com acervo utilizável. Os
detalhes não aparecem na resposta HTTP com a configuração padrão do Actuator
(`show-details` não é configurado).

Se uma versão futura da lib atualizar esse indicator para o Actuator do Spring
Boot 4, o significado de cada estado e o que fazer em caso de `CRITICAL`/`EXPIRED`
está no
[manual de monitoramento da lib](https://github.com/sesgo-ti/icpbrasil-truststore/blob/main/docs/manual-monitoramento.md).

## Para desenvolvimento local

No modo `icpbrasil`, a primeira subida baixa o acervo do ITI pela rede: isso exige
conectividade de saída. Se a rede falhar, a aplicação não sobe (comportamento
*fail-fast*, configurável via `icpbrasil-truststore.bootstrap.fail-fast`, mas manter
`true` é o recomendado mesmo em dev). Não há acervo de exemplo embutido.

Sem rede ou sem certificado ICP-Brasil, use o modo `simulacao`: ele não usa o
acervo e funciona offline, mas as assinaturas não têm validade jurídica.

Essa dependência de rede não termina na subida: a cada assinatura/validação, a
pipeline também consulta OCSP e CRL dos endpoints específicos da AC emissora
do certificado em questão, endpoints diferentes do `acraiz.icpbrasil.gov.br` usado
só para o acervo. Em rede com proxy/firewall restritivo, é comum a subida funcionar
normalmente e só uma chamada de assinatura/validação falhar depois, por não
alcançar esses outros endpoints.

Lembre também que `SAFIRA_TRUSTSTORE_DIR` precisa apontar para um diretório
gravável pelo seu usuário: o valor versionado no `application.yml`
(`/var/safira/icpbrasil-truststore`) normalmente não é, em uma máquina de
desenvolvimento comum. A CLI (`safira assinar`/`validar` e `safira servidor`) usa
outro padrão: `${user.home}/.safira/icpbrasil-truststore`.
