# Translating Andaru

Andaru's texts are in `web/src/locales`: `en.json` has every text, and each other file is one language. The page shows the
English of a text that a language lacks. This page says which words to use in French (`fr`) and Brazilian Portuguese
(`pt-BR`).

Use one word for one thing on every page, exactly as the tables have it, so that a later change of a word is one
search. The words are those of a router's administrator, and those that pfBlockerNG uses in the same language, as its
texts stand beside Andaru's. What pfBlockerNG's own terms mean is in
[its glossary](https://github.com/pfBlockerNG/pfBlockerNG/blob/devel/docs/misc/interface-glossary.md).

## Rules for both languages

- Translate what the sentence says to its reader, not its words. Look at where the text stands: the key names the page.
- `{placeholders}` and text in `` `backticks` `` stay as they are. A placeholder may move within the sentence.
- A page, button or field that a sentence names has exactly the words of its own label: "Network › DNS" is
  "Réseau › DNS" and "Rede › DNS".
- Only the first word of a label has a capital, besides names.
- Names of products and protocols stay: Andaru, Netplane, pfBlockerNG, pfB-DNS, Unbound, WireGuard, Proxy ARP, VLAN, MTU.
- French and Brazilian Portuguese count 0 as singular, so the text of a `.one` key keeps its `{count}` where the English
  has one, and never says "one" where the count can be 0.

| | French | Brazilian Portuguese |
| --- | --- | --- |
| The reader | vous | você |
| Buttons and actions | infinitive: Enregistrer | infinitive: Salvar |
| Instructions in a sentence | Saisissez une adresse. | Digite um endereço. |
| Before `:` `;` `?` `!` | a no-break space, U+00A0 | no space |
| Quotes | « … », with U+00A0 inside | "…" |

## Actions and states

| English | French | Brazilian Portuguese | Meaning, where it is not obvious |
| --- | --- | --- | --- |
| Save | Enregistrer | Salvar | Changes no traffic: only an apply does |
| Review and apply | Vérifier et appliquer | Revisar e aplicar | |
| Apply, an apply | Appliquer, une application | Aplicar, uma aplicação | |
| Confirm | Confirmer | Confirmar | Keeps what was applied. Without it, the firewall rolls back |
| Roll back, rollback | Revenir en arrière, retour en arrière | Reverter, reversão | |
| Saved, applied, confirmed | enregistrée, appliquée, confirmée | salva, aplicada, confirmada | The three states of a configuration |
| Draft | brouillon | rascunho | Saved, but not applied |
| Pending | en attente | pendente | |
| Add, edit, delete | Ajouter, modifier, supprimer | Adicionar, editar, excluir | |
| Remove | Retirer | Remover | Takes something out of a list or a group and does not delete it |
| Close, cancel | Fermer, annuler | Fechar, cancelar | |
| Dismiss | Ignorer | Dispensar | Takes a message away |
| Refresh | Actualiser | Recarregar | Never "atualizar", which is an update |
| Reload | Recharger | Recarregar | |
| Reset | Réinitialiser | Redefinir | |
| Enable, disable | Activer, désactiver | Habilitar, desabilitar | |
| On, off | Activé, désactivé | Ativado, desativado | |
| Status | Statut | Status | The column or field |
| State | État | Estado | Also a connection that the firewall remembers |
| Settings | Paramètres | Configurações | |
| Configuration | Configuration | Configuração | The whole of the settings |

## Firewall

| English | French | Brazilian Portuguese | Meaning, where it is not obvious |
| --- | --- | --- | --- |
| Accept | Accepter | Aceitar | The action of a rule |
| Allow, permit | Autoriser | Permitir | |
| Drop, block | Bloquer | Bloquear | Discarded without an answer. In a sentence: supprimé silencieusement, descartado silenciosamente |
| Reject | Rejeter | Rejeitar | Discarded with an answer. Never "refuser" |
| Deny | Refuser | Negar | |
| Firewall rule | Règle de pare-feu | Regra de firewall | |
| Zone | Zone | Zona | A group of networks that rules name |
| Alias | Alias | Alias (plural: aliases) | A named list of addresses or ports |
| Port forward | Redirection de port | Redirecionamento de porta | |
| Outbound NAT, 1:1 NAT | NAT sortant, NAT 1:1 | NAT de saída, NAT 1:1 | |
| Inbound, outbound | entrant, sortant | de entrada, de saída | |
| Source, destination | Source, destination | Origem, destino | |
| Match (column) | Critères | Critérios | What a rule applies to |
| No match | Aucune correspondance | Nenhuma correspondência | |
| Default policy | Politique par défaut | Política padrão | What happens when no rule matches |
| Target (of a port forward) | Cible | Alvo | Never the word for the destination: a rule matches that |
| Masquerade, NAT reflection | Masquerade, réflexion NAT | Masquerade, reflexão NAT | |
| Anti-lockout | Anti-verrouillage | Anti-lockout | |
| Mapping (UPnP, 1:1 NAT) | Mappage | Mapeamento | |
| Fetch (a list, a repository) | Récupérer | Obter | |
| Traffic simulator | Simulateur de trafic | Simulador de tráfego | |

## Network

| English | French | Brazilian Portuguese | Meaning, where it is not obvious |
| --- | --- | --- | --- |
| Segment | Segment | Segmento | A network of the firewall with its own addresses. Not a subnet |
| Management segment | Segment d'administration | Segmento de gerenciamento | |
| Interface, link | Interface, lien | Interface, link | |
| Uplink | Uplink | Uplink | A connection towards the internet |
| Gateway | Passerelle | Gateway | |
| Virtual IP | IP virtuelle | IP virtual | |
| Held address | Adresse attribuée | Endereço atribuído | A virtual IP that the firewall has itself. Proxy ARP only answers for one. An address from DHCP is "obtenue par DHCP", "obtido por DHCP", never this word |
| Bond | Agrégation | Bond | |
| Bridge | Pont | Bridge | |
| Delegated prefix | Préfixe délégué | Prefixo delegado | |
| Offloads | Déchargement matériel | Offload de hardware | Work that the network card does |
| Hostname | Nom d'hôte | Nome de host | |

## DHCP and DNS

| English | French | Brazilian Portuguese | Meaning, where it is not obvious |
| --- | --- | --- | --- |
| Lease, static lease | Bail (plural: baux), bail statique | Concessão, concessão estática | |
| Range | Plage | Faixa | |
| Resolver | Résolveur | Resolvedor | |
| Recursive mode, forward mode | Mode récursif, mode de transfert | Modo recursivo, modo de encaminhamento | |
| Upstream server | Serveur en amont | Servidor upstream | The DNS server that is asked in forward mode |
| Register (a lease in DNS) | Publier | Registrar | Never "enregistrer", which is to save |
| Listener (metrics) | Service d'écoute | Serviço de escuta | |
| Plain HTTP, plain DNS, cleartext | HTTP en clair, DNS en clair, en clair | HTTP sem criptografia, DNS sem criptografia, sem criptografia | |
| Placeholder (in a request) | Variable | Variável | |
| Prefix delegation, router advertisement | Délégation de préfixe, annonce de routeur | Delegação de prefixo, anúncio de roteador | |
| Search domain | Domaine de recherche | Domínio de pesquisa | |
| Dynamic DNS | DNS dynamique | DNS dinâmico | |

## VPN and certificates

| English | French | Brazilian Portuguese | Meaning, where it is not obvious |
| --- | --- | --- | --- |
| Peer | Pair | Peer | |
| Endpoint | Endpoint | Endpoint | |
| Allowed IPs | IP autorisées | IPs permitidos | |
| Preshared key | Clé prépartagée | Chave pré-compartilhada | |
| Unresolved (key, secret) | Manquant | Faltando | A backup leaves it out, so it has to be entered again after a restore |
| Missing (a segment, zone or alias that is gone) | Manquant | Ausente | |
| Initiate, terminate (IPsec) | Établir, couper | Iniciar, encerrar | |
| Child SA | SA fille | SA filha | |
| Rekey | Renouvellement des clés | Renovação das chaves | |
| Responder | Répondeur | Respondente | |
| Route-based, policy-based | Basé sur le routage, basé sur les politiques | Baseado em rotas, baseado em políticas | |
| Road-warrior, handshake, keepalive | (as in English) | (the same) | |
| Client override (OpenVPN) | Paramètres par client | Configurações por cliente | What applies to one client only |
| Data ciphers | Chiffrements des données | Cifras de dados | |
| Remote access | Accès distant | Acesso remoto | |
| Certificate authority, CA | Autorité de certification, AC | Autoridade certificadora, CA | |
| Root, intermediate, parent CA | AC racine, intermédiaire, parente | CA raiz, intermediária, pai | |
| Issuing CA, signing CA | AC émettrice, AC de signature | CA emissora, CA assinante | |
| Trusted CA, trust anchor | AC de confiance, ancre de confiance | CA confiável, âncora de confiança | |
| Common name (CN) | Nom commun (CN) | Nome comum (CN) | |
| Subject alternative names (SANs) | Noms alternatifs du sujet (SAN) | Nomes alternativos do assunto (SANs) | |
| Secret store | Magasin de secrets | Armazenamento de segredos | |
| Self-signed | Autosigné | Autoassinado | |
| Subject | Sujet | Assunto | Of a certificate |
| Revoke | Révoquer | Revogar | |
| ACME order, challenge, directory | Commande ACME, défi, répertoire | Pedido ACME, desafio, diretório | |

## Accounts

| English | French | Brazilian Portuguese | Meaning, where it is not obvious |
| --- | --- | --- | --- |
| Account, user | Compte, utilisateur | Conta, usuário | |
| Login | Identifiant | Login | The name an account signs in with |
| Username | Nom d'utilisateur | Nome de usuário | The name for another service |
| Sign in, sign out | Se connecter, se déconnecter | Entrar, sair | |
| Role | Rôle | Função | |
| Capability (of a role, a session or a token) | Droit | Permissão | What an account may do |
| Capability (of a device, as LLDP reports it) | Capacité | Capacidade | What a device is or can do, such as bridge or router |
| Capability (of an add-on's container) | Capacité | Capacidade | A Linux capability that its manifest asks for |
| Capability (what a version or a build offers) | Fonctionnalité | Funcionalidade | No text of Andaru has it yet |
| Permission (of an add-on) | Autorisation | Permissão | What an add-on may do |
| API token, scope | Jeton d'API, portée | Token de API, escopo | |
| Single sign-on | Authentification unique | Autenticação única | |

## System, updates and add-ons

| English | French | Brazilian Portuguese | Meaning, where it is not obvious |
| --- | --- | --- | --- |
| Box, this device | Appareil | Dispositivo | The machine that Andaru runs on. Not a device that Netplane asks |
| Dashboard | Tableau de bord | Painel | |
| Update | Mise à jour | Atualização | |
| Upgrade | Mise à niveau | Atualização das configurações | Answering the questions that a new version has about the saved settings |
| Stage an update | Préparer une mise à jour | Preparar uma atualização | It is downloaded, and starts with the next reboot |
| Deployment | Image système | Imagem do sistema | One of the system versions that the box can start |
| Reboot | Redémarrer | Reiniciar | |
| Backup, restore | Sauvegarde, restaurer | Backup, restaurar | |
| Factory reset | Réinitialisation d'usine | Redefinição de fábrica | |
| Safe mode | Mode sans échec | Modo de segurança | Andaru starts without its add-ons |
| Active, standby | Actif, de secours | Ativo, standby | The two firewalls of a settings sync |
| Node, repository (settings sync) | Nœud, dépôt | Nó, repositório | |
| Join (a repository) | Rejoindre, l'adhésion | Ingressar, o ingresso | |
| Commit, push, pull | Commit, envoi, récupération | Commit, envio, pull | |
| Allowed signers, deploy key, host key | Signataires autorisés, clé de déploiement, clé d'hôte | Signatários permitidos, chave de implantação, chave de host | |
| Passphrase | Phrase secrète | Frase secreta | |
| Store (what a backup holds) | Données | Dados | Not the secret store |
| Head (of the settings repository) | Dernier commit | Commit mais recente | |
| Management LAN | LAN d'administration | LAN de gerenciamento | |
| Preview | Aperçu, prévisualiser | Prévia, visualizar | |
| Invalid | Invalide | Inválido | |
| Live (roles, permissions, configuration) | En vigueur | Em vigor | Never "actif", "ativo", which is the active node |
| Live (state of a device) | En direct | Em tempo real | |
| Carries a segment | Porte un segment | Transporta um segmento | |
| Unresolved, not realized (an interface) | Introuvable, non créée | Não encontrada, não criada | |
| Stored (a secret, a key) | Enregistré | Armazenado | |
| Regular file | Fichier ordinaire | Arquivo comum | |
| IP check service (dynamic DNS) | Service de détection d'IP | Serviço de verificação de IP | |
| Wildcard, loopback, URL query | Wildcard, loopback, paramètres de requête | Curinga, loopback, query | |
| Fed from a URL (an alias) | Obtenu depuis une URL | Obtido de uma URL | |
| Link-local | Lien local | Link-local | |
| LACP rate | Fréquence LACP | Taxa LACP | |
| Widget, layout | Widget, disposition | Widget, layout | |
| Audit log, logs | Journal d'audit, journaux | Log de auditoria, logs | |
| Scrape | Collecte | Coleta | Prometheus reads the metrics |
| Add-on | Extension | Extensão | |
| Event bus, topic | Bus d'événements, topic | Barramento de eventos, tópico | |
| Privileged (add-on), health | Privilégiée; saine, défaillante | Privilegiada; saudável, com falha | |
| Catalog, manifest, release notes | Catalogue, manifeste, notes de version | Catálogo, manifesto, notas de versão | |
| Deprecated | Obsolète | Em desuso | |
| Notification channel, severity | Canal de notification, gravité | Canal de notificação, severidade | |
| Retention, remote forwarding (logs) | Conservation, transfert distant | Retenção, encaminhamento remoto | |
| Authorization (header), chat ID | Authorization, ID de chat | Authorization, ID do chat | |

## pfBlockerNG

| English | French | Brazilian Portuguese | Meaning, where it is not obvious |
| --- | --- | --- | --- |
| Feed | Liste | Feed | What pfBlockerNG downloads, in pfBlockerNG's own words |
| Group | Groupe | Grupo | Feeds and other entries with one action |
| Custom List | Liste personnalisée | Lista personalizada | Entries that the user types |
| Entry (of a feed or a list) | Entrée | Entrada | |
| Wildcard Blocking | Blocage avec sous-domaines | Bloqueio com subdomínios | |
| TLD Allow | TLD autorisés | TLDs permitidos | Blocks every other TLD |
| Shared-hosting suffix | Suffixe d'hébergement mutualisé | Sufixo de hospedagem compartilhada | Many owners have names under it, such as github.io |
| List (the entries that an Update builds) | Table, entrées | Lista | In French "liste" is the feed |
| List script | Script de liste | Script de feed | |
| Direction, narrowed | Sens, restreint | Sentido, restrito | Of a group's rule |
| Discontinued, put off | Abandonnée, reportée | Descontinuado, adiada | A feed; an Update |
| Predefined feed, own version | Liste prédéfinie, version personnelle | Feed predefinido, versão própria | |
| Credential set | Jeu d'identifiants | Conjunto de credenciais | |
| Match (action) | Détection | Detecção | Only counts and logs |
| Exempt (action) | Exempter | Isentar | |
| Unlock | Débloquer, déblocage | Desbloquear, desbloqueio | Lets an address through for a time |
| Block again | Bloquer à nouveau | Bloquear novamente | Ends an unlock early |
| Block downloads from private addresses | Bloquer les téléchargements depuis des adresses privées | Bloquear downloads a partir de endereços privados | |
| Allowed private hosts | Hôtes privés autorisés | Hosts privados permitidos | |
| Failed downloads per day | Échecs de téléchargement par jour | Falhas de download por dia | |
| Process again | Traiter à nouveau | Processar novamente | |
| Update | Mise à jour | Atualização | Downloads the feeds and builds the lists |

## Netplane

| English | French | Brazilian Portuguese | Meaning, where it is not obvious |
| --- | --- | --- | --- |
| Device | Équipement | Dispositivo | A switch, access point or router. On Network › Interfaces it is the kernel's name: périphérique, dispositivo |
| Target | Cible | Alvo | A device that Netplane asks |
| Poll | Interroger, interrogation | Consultar, consulta | |
| Faceplate | Façade | Painel frontal | |
| Attachment | Point de connexion | Ponto de conexão | The port or Wi-Fi network that a client is on |
| VLAN flow | Parcours VLAN | Percurso da VLAN | |
| Dead end | Impasse | Sem saída | A VLAN that the other side does not carry |
| Leak, mismatch | Fuite, incohérence | Vazamento, divergência | |
| Finding | Anomalie | Anomalia | |
| Tagged, untagged | Étiqueté, non étiqueté | Marcada, não marcada | |
| Speed, throughput | Vitesse, débit | Velocidade, vazão | Of a link; of its traffic |
| Endpoint | Terminal | Endpoint | What stands at the end of the path. WireGuard's Endpoint stays |
| VLAN overlay | Calque VLAN | Sobreposição de VLAN | |
| Driver, transceiver | Pilote, module optique | Driver, transceptor | |
| Fleet | Parc | Rede | |
