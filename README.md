# NickFinder

[![CI](https://github.com/excanear/nickfinder/actions/workflows/ci.yml/badge.svg)](https://github.com/excanear/nickfinder/actions/workflows/ci.yml)
[![Licença: MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-blue.svg)](LICENSE)
![Windows](https://img.shields.io/badge/plataforma-Windows-0078D6)
![.NET 8](https://img.shields.io/badge/.NET-8-512BD4)
[![Release](https://img.shields.io/github/v/release/excanear/nickfinder)](https://github.com/excanear/nickfinder/releases/latest)

Ferramenta de OSINT para Windows, com cadeia de custódia. Parte de um username e vai até as contas, as identidades, os pivôs (e-mail e domínio) e um relatório com evidências.

```
username → contas em ~650 sites → identidades → pivôs (e-mail, domínio) → relatório com evidências e auditoria
```

- **Evidência verificável:** cada resposta é salva com o SHA-256 no nome do arquivo, e cada ação entra num log encadeado por hash que detecta alteração.
- **Correlação de verdade:** separa a pessoa dos homônimos por foto (hash perceptivo), links, nome e e-mail. O username nunca conta como sinal.
- **Pivôs de red team:** SPF e DMARC falsificáveis, registro RDAP, subdomínios em certificados públicos, Gravatar e vazamentos (HIBP).
- **Ética embutida:** todo caso exige autorização registrada, só usa dados públicos e não contorna proteções.

Também tem o módulo original, um buscador de nicks livres de Minecraft com varreduras de 3 a 6 caracteres, favoritos e exportação.

📚 **Documentação completa:** [excanear/nickfinder-docs](https://github.com/excanear/nickfinder-docs)

## Usar

Baixe o `NickFinder-1.3.0-win-x64.zip` na [página de releases](https://github.com/excanear/nickfinder/releases/latest), extraia e rode `NickFinder.exe`. É um arquivo único e não precisa do .NET instalado. O `SHA256SUMS.txt` do release permite conferir o download.

Para compilar você mesmo: `dotnet publish src/NickFinder.App -c Release -o dist`.

Em cada módulo:

- **Varrer tudo**: todas as combinações em ordem alfabética.
- **Aleatório**: todas as combinações em ordem embaralhada, sem repetir. Os nicks livres aparecem desde o começo.
- **Palavras**: só as palavras de um arquivo .txt que tenham o tamanho do módulo.
- **Filtros**: caracteres (a-z, 0-9, _), "começa com", "termina com" e padrão (`C` consoante, `V` vogal, `L` letra, `D` dígito, `?` qualquer, minúsculas = fixo).

A varredura pode ser pausada e retomada, inclusive depois de fechar o app. Os dados ficam em `%LOCALAPPDATA%\NickFinder`.

## Checagem

- **Sem login**: consulta pública da Mojang em lotes de 10 nomes. Um nome sem dono aparece como "Provavelmente livre", porque ele ainda pode estar bloqueado ou reservado.
- **Com login**: confirma cada nome livre no endpoint oficial e mostra se está "Livre" ou "Bloqueado". Há duas formas de entrar, em Configurações:
  1. Conta Microsoft, com o Client ID de um app registrado no Azure. Apps novos podem precisar de aprovação da Mojang.
  2. Colar um token de acesso do Minecraft. Ele vale cerca de 24 h e fica guardado criptografado com o DPAPI do Windows.

## Tempo das varreduras (60 consultas/min, 10 nomes por consulta)

| Módulo | Combinações | Varrer tudo |
|---|---|---|
| 3 | 50.653 | ~1 h 25 min |
| 4 | 1,87 mi | ~2 dias |
| 5 | 69,3 mi | ~2,5 meses |
| 6 | 2,57 bi | ~8 anos |

Filtros reduzem muito esse tempo. Por exemplo, 5 caracteres só com letras dá 11,9 milhões de nomes (cerca de 14 dias).

## Investigações

Verificação de presença de um username em cerca de 650 sites, usando somente dados públicos.

1. **Caso.** Cada investigação começa com um caso: nome, alvo, escopo e autorização. A autorização é obrigatória e vai para o log e para o relatório.
2. **Variações.** A partir de `joao.silva` o app gera `joaosilva`, `joao_silva`, `joao-silva`, versões leet (`j040.51lv4`) e sufixos que você escolher.
3. **Verificação.** Cada site é consultado seguindo as regras do catálogo [WhatsMyName](https://github.com/WebBreacher/WhatsMyName). O resultado é um destes:
   - **Encontrada:** o código HTTP e o texto esperado para "existe" bateram.
   - **Não encontrada:** bateu a regra de "não existe".
   - **Inconclusiva:** a resposta não bateu com nenhuma regra. Em geral é bloqueio anti-bot (HTTP 403/429) ou mudança no site. Confira manualmente.
   - **Erro:** falha de rede ou tempo esgotado.

   O Minecraft é verificado pela API oficial da Mojang.
4. **Evidência.** A resposta de cada conta encontrada ou inconclusiva é salva em `evidencias/caso-N/<sha256>.bin`. O nome do arquivo é o SHA-256 do conteúdo, então qualquer alteração no arquivo fica evidente.
5. **Auditoria.** Cada ação (caso criado, verificação iniciada, conta encontrada, relatório exportado) entra num log encadeado. O hash de cada entrada inclui o hash da anterior. O app recalcula a cadeia e mostra se algum registro foi alterado depois de gravado.
6. **Análise de perfis.** Ao fim da verificação, o app lê a resposta de cada conta encontrada e extrai o nome exibido, a bio, a localização, a foto e os links. Ele usa as meta tags Open Graph e Twitter, o JSON-LD, os links `rel="me"` e as respostas JSON de APIs. A foto é baixada, guardada como evidência e recebe um hash perceptivo (dHash de 64 bits). O botão "Analisar perfis" refaz a análise a partir das evidências salvas, mas só usa um arquivo se o SHA-256 dele ainda bater com o registrado na coleta.
7. **Identidades.** As contas são comparadas duas a duas, procurando estes sinais:
   - Um perfil tem link para o outro.
   - Os dois apontam para o mesmo link externo.
   - Têm a mesma foto, mesmo com tamanho ou compressão diferente.
   - Publicam o mesmo e-mail.
   - Têm o mesmo nome, a mesma bio ou a mesma localização.

   **O username nunca conta como sinal**, porque é justamente o que todas as contas têm em comum. Contas ligadas por sinais fortes formam uma identidade (confiança alta). Contas com sinal fraco entram como "possíveis". As demais ficam listadas à parte, porque provavelmente são outras pessoas com o mesmo username.
8. **Grafo.** Mostra as contas e os atributos que elas compartilham, com zoom e arrasto. Também pode ser exportado em GraphML, que abre no Gephi e no yEd.
9. **Pivôs.** E-mails, domínios próprios e perfis em outras redes encontrados nos perfis viram sugestões na aba Pivôs. Você também pode adicionar um à mão. **Nada é investigado sozinho:** cada pivô só é consultado quando você clica em Investigar, e o app lembra de conferir o escopo do caso antes.
   - **Domínio:**
     - DNS (A, AAAA, MX, NS, TXT), consultado por DNS-over-HTTPS.
     - **Segurança de e-mail:** avalia SPF e DMARC e diz se um e-mail falso em nome do domínio tende a ser entregue.
     - Registro via RDAP, o sucessor oficial do WHOIS: registrador, datas e alerta de domínio recém-registrado.
     - Subdomínios em certificados públicos (Certificate Transparency, via crt.sh), com destaque para nomes como dev, staging e vpn.
     - Página inicial, de onde saem e-mails publicados e perfis em redes sociais.
   - **E-mail:**
     - Domínio e MX do endereço.
     - Perfil público no Gravatar.
     - Vazamentos no Have I Been Pwned, se você informar sua chave da API em Configurações. A chave fica cifrada com DPAPI.
   - **Username:** "Verificar nos sites" coloca o username na lista de verificação.

   Cada resposta é guardada em `evidencias/caso-N/pivos/<sha256>.bin`, e as fontes consultadas, com código HTTP e SHA-256, entram na auditoria. Links e e-mails da marca do próprio site (redes oficiais, contato, dados da organização no JSON-LD) são descartados, porque não são da pessoa.
10. **Relatório.** Disponível em HTML (com identidades, sinais, o grafo em SVG e os pivôs investigados), em JSON (com perfis, sinais, identidades, grafo e pivôs) e em CSV.

Limites, de propósito:
- Somente páginas públicas. Não faz login em contas de terceiros.
- Pivôs usam só fontes públicas e oficiais. O app não testa se um e-mail tem conta num site usando formulários de cadastro ou de recuperação de senha.
- Não contorna proteções dos sites (Cloudflare, captchas) e não usa proxies. Um site que bloqueia o acesso aparece como inconclusivo.
- O ritmo é limitado por site (30 consultas/min por padrão) e há um teto de consultas simultâneas. Os dois são ajustáveis em Configurações.
- Sites adultos ficam de fora por padrão.

Use apenas em investigações autorizadas, como pentest e red team com contrato, avaliação de exposição de uma organização, verificação da sua própria pegada digital ou pesquisa acadêmica. Siga a LGPD e as leis aplicáveis.

Medição real com 652 sites, 12 consultas simultâneas: cerca de 45 segundos por username. Um username inventado não teve nenhum falso positivo.

Exemplo real, com o username `torvalds`: 90 contas encontradas. A análise juntou GitHub e Gists (mesma foto) com Snapchat e Teletype (mesmo nome, "Linus Torvalds") numa identidade. As outras 86 contas não têm sinal em comum, e várias mostram nomes de outras pessoas (por exemplo, no Kaggle, no Pinterest e no Mixcloud).

## Desenvolvimento

```
dotnet test tests/NickFinder.Core.Tests
dotnet run --project src/NickFinder.App
dotnet publish src/NickFinder.App -c Release -o dist
```

- `src/NickFinder.Core`: geradores de nomes, cliente da API Mojang, login Microsoft, SQLite e motor de varredura.
- `src/NickFinder.Core/Osint`: catálogo de sites, variações de username, verificador, casos com auditoria encadeada, extração de perfis, correlação, grafo e relatórios.
- `src/NickFinder.Core/Osint/Pivots`: pivôs de e-mail e domínio (DNS-over-HTTPS, SPF/DMARC, RDAP, Certificate Transparency, Gravatar, HIBP).
- `src/NickFinder.App`: interface em WPF com WPF-UI, no padrão MVVM.

A variável de ambiente `NICKFINDER_DATA` troca a pasta de dados (padrão `%LOCALAPPDATA%\NickFinder`). Ela serve para testes ou para um modo portátil.

## Licença

Código sob a [licença MIT](LICENSE). Os dados de detecção em `vendor/wmn/` seguem a licença CC BY-SA 4.0 (veja Créditos).

## Créditos

As regras de detecção de sites vêm do projeto [WhatsMyName](https://github.com/WebBreacher/WhatsMyName), Copyright (C) 2015-2026 Micah Hoffman, licenciado sob [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). A cópia embutida está em `vendor/wmn/`, sem modificações. Veja `vendor/wmn/NOTICE.md`.

Não é afiliado à Mojang, à Microsoft nem ao projeto WhatsMyName.
