# lfwall — Spécification technique

**Statut :** v1.0 — Spécification normative complète pour la version `1.0.0`
(ABI **v11**). Sections 3 (DSL), 4 (API Luau), 5 (maps), 6 (dataplane XDP/TC),
7 (CLI), 8 (sécurité & privilèges), 9 (décisions & posture d'audit D21) et 10
(extensions v1.0).
**Public :** guide d'implémentation du projet. Précis et normatif sur le DSL ; les
notes d'implémentation (🔒) donnent les contraintes techniques descendantes.

---

## 1. Vue d'ensemble

lfwall est un pare-feu Linux basé sur eBPF :

- **Fast path dans le noyau** : programme XDP générique piloté par des maps BPF ;
- **Configuration userspace** : un DSL déclaratif (section 3) pour ~90 % des
  règles, des scripts Luau sandboxés pour l'inspection avancée (section 4) ;
- **Hot-reload atomique** : double génération de maps, swap en une écriture ;
- **Slow-path avec cache** : paquets marqués `inspect` remontent au démon Luau,
  verdicts mis en cache (map LRU, TTL).
- **Offload NIC opportuniste** : sur smart NIC supportant le flow steering,
  les verdicts sont devancés au matériel en best-effort — le noyau fait foi
  (section 6.1).

**Non-objectifs v1 :** NAT, translation de ports, QoS, clustering,
rejection actif (RST/ICMP) en fast path.

---

## 2. Architecture

Résumé (le détail vit dans le document de design) :

```
rules.fw ──► [Parser DSL] ────┐
                              ├──► RuleSet IR ──► Maps BPF (gen 0/1) ──► XDP
advanced.lua ──► [VM Luau] ───┘        ▲ swap atomique                   │
                                       └────────── ring buffer ──► on_inspect()
```

Composants : `parser` (DSL + routesets → IR), `luau-vm` (inspection),
`compiler` (IR → maps), `daemon` (CLI, reload, slow-path),
`xdp-prog` (C, générique).

---

## 3. Le DSL (`*.fw`)

### 3.1 Principes

1. **Déclaratif et déterministe** : une règle est une condition + un verdict ;
   aucune instruction, aucun effet de bord. L'ordre est la seule structure de
   contrôle.
2. **Turing-incomplet volontairement** : pas de boucles ni de fonctions dans les
   conditions. Ce qui est calculatoire part en Luau (section 4).
3. **Compilation déterministe** : un fichier valide doit produire exactement le
   même IR à chaque compilation (reproductibilité, diff friendly, tests).
4. **Échouer tôt et fort** : toute erreur bloquante au chargement ; le démon ne
   déploie jamais une config qui ne parse pas ou ne valide pas. Les avertissements
   (règles inatteignables, doublons) n'empêchent pas le déploiement.

### 3.2 Lexique

| Élément | Forme | Exemples |
|---|---|---|
| Mots-clés | réservés, bas de casse | `rule`, `chain`, `set`, `macro`, `ruleset`, `unrule`, `allow`… |
| Identifiants | `[a-zA-Z_][a-zA-Z0-9_]*` | `admin_nets`, `web_in` |
| Chaînes | `"..."` (échappes `\"` `\\`) | `"eth0"`, `"allow-ssh"` |
| Nombres | décimaux, suffixes `k`/`m` (contextuels) | `22`, `10k` |
| Plages | `N..M` | `30000..30010` |
| CIDR | IPv4/IPv6 + `/prefix` | `10.0.0.0/8`, `2001:db8::/32` |
| IP | IPv4/IPv6 sans préfixe (gateway) | `203.0.113.1`, `2001:db8::1` |
| Durées | `N` + `s` \| `m` \| `h` | `30s`, `5m` |
| Taux | `N` `/` `s` \| `m` \| `h` | `10/s`, `1k/m` |
| Commentaires | `#` jusqu'à EOL, ou `/* ... */` | |

Les mots-clés ne peuvent pas servir d'identifiants. Le lexique distingue
contextuellement `m` (durée/minute) et `m` (multiplicateur) : jamais ambigu car
les positions s'excluent.

**Mise en page libre** : espaces, fins de ligne et commentaires sont
sémantiquement inexistants. Seul `;` termine une déclaration — une règle peut
s'étaler sur plusieurs lignes :

    rule "mgmt-ssh"
        allow tcp
        from admin_nets
        dport 22;

### 3.3 Grammaire (EBNF complète)

```ebnf
file        ::= version? ( item | ruleset_decl | routeset_decl | route_stmt
                          | default_decl )* ;

item        ::= include | set_decl | macro_decl | chain_def | anon_chain ;

(* --- défaut des hooks (M3) : racine du fichier, au plus une fois --- *)
default_decl ::= "default" ( "drop" | "allow" ) ";" ;
              (* verdict des (interface, hook) sans chaîne, à la place des
                 défauts fixes drop/allow de 3.4 ; "inspect" = erreur
                 bloquante (3.6), "reject" accepté par le parseur mais non
                 spécifié (traité comme "drop") *)

ruleset_decl ::= "ruleset" IDENT extends? "{" ( item | ruleset_decl )* "}" ;
routeset_decl ::= "routeset" IDENT on_clause? via_clause? extends?
                  "{" ( include | route_stmt | unroute_stmt )* "}" ;
extends     ::= "extends" IDENT ( "," IDENT )* ;

(* --- routes (3.11) : ordre imposé — matchers, gateway, via en dernier --- *)
route_stmt     ::= "route" STRING? expr? gateway_clause? via_clause? ";" ;
gateway_clause ::= "gateway" IP ;
via_clause     ::= "via" STRING ;
on_clause      ::= "on" ifaces ;
unroute_stmt   ::= "unroute" STRING ";" ;

version     ::= "version" NUMBER ";" ;
include     ::= "include" STRING ";" ;

(* --- sets nommés --- *)
set_decl    ::= "set" IDENT "=" "{" ( elem ( "," elem )* )? "}" dynamic? ";" ;
elem        ::= CIDR | NUMBER | range ;
dynamic     ::= "dynamic" ;

(* --- macros --- *)
macro_decl  ::= "macro" IDENT "(" params? ")" "{" macro_stmt* "}" ;
params      ::= IDENT ( "," IDENT )* ;
macro_stmt  ::= rule_stmt | macro_use ;          (* pas de decl imbriquée *)

(* --- chaînes --- *)
chain_def   ::= "chain" IDENT hook "{" policy statement* "}" ;
anon_chain  ::= hook "{" policy statement* "}" ;   (* cas courant *)
hook        ::= ( "ingress" | "egress" ) ( "on" ifaces )? ;
ifaces      ::= STRING ( "," STRING )* ;
policy      ::= "policy" verdict with_clause? ";" ;  (* obligatoire ;
                                                       inspect exige with limit *)

statement   ::= rule_stmt | macro_use | unrule_stmt ;
unrule_stmt ::= "unrule" STRING ";" ;

(* --- règles --- *)
rule_stmt   ::= "rule" STRING? verdict expr? with_clause? ";" ;
verdict     ::= "allow" | "drop" | "inspect" | "reject" ;  (* reject : 10.1 *)
with_clause ::= "with" modifier ( "," modifier )* ;
modifier    ::= "log" "rate" rate                  (* GCRA sur les événements de
                                                      log ; implique "log" *)
              | "log"
              | "counter"
              | "ttl" duration                    (* verdicts inspect *)
              | "on-miss" ( "allow" | "drop" )    (* verdict provisoire du paquet
                                                        remonté au démon *)
              | "limit" rate                      (* token bucket *)
              | reject_kind                       (* verdict "reject" seulement *)
              | "comment" STRING                  (* ≤ 128 caractères *)
              ;
reject_kind ::= "tcp-reset" | "icmp-unreachable" | "icmp-admin-prohibited" ;

macro_use   ::= IDENT "(" args? ")" ";" ;
args        ::= arg ( "," arg )* ;
arg         ::= NUMBER | STRING | CIDR | range | IDENT ;

(* --- expressions de match --- *)
expr        ::= or_expr ;
or_expr     ::= and_expr ( "or" and_expr )* ;
and_expr    ::= not_expr ( "and" not_expr )* ;
not_expr    ::= "not" matcher | matcher ;         (* v1 : voir 3.5.3 *)

matcher     ::= "from" addr_spec | "to" addr_spec
              | proto
              | "dport" port_spec | "sport" port_spec
              | "port" port_spec                   (* alias de dport *)
              | "state" state_list
              | "conns" rate                       (* temporel : > N nouvelles
                                                        connexions / fenêtre *)
              | "len" len_spec
              | "flags" flag_list                  (* exige tcp dans la même
                                                        conjonction *)
              | "type" icmp_type ( "code" NUMBER )?  (* exige icmp ou icmpv6 dans
                                                        la même conjonction *)
              | "fragment"                         (* fragment non initial *)
              | "vlan" vlan_spec | "cvlan" vlan_spec ;

addr_spec   ::= CIDR | IDENT | "any" ;
proto       ::= PROTO_NAME                        (* nom IANA : tcp, udp, sctp,
                                                        dccp, icmp, icmpv6, esp,
                                                        ah, gre, ospf, vrrp… *)
              | "proto" NUMBER ;                  (* n'importe quel n° IANA *)
port_spec   ::= NUMBER | range | IDENT | port_list ;
port_list   ::= "{" NUMBER ( "," NUMBER )* "}" ;
state_list  ::= state ( "|" state )* ;
state       ::= "new" | "established" | "related" | "invalid" ;
len_spec    ::= NUMBER | range ;
flag_list   ::= FLAG ( "|" FLAG )* ;             (* fin, syn, rst, psh, ack, urg,
                                                    ece, cwr ; tous les flags
                                                    listés doivent être posés *)
icmp_type   ::= NUMBER | ICMP_TYPE_NAME ;        (* 0..255, ou nom usuel *)
vlan_spec   ::= "none" | port_spec ;             (* ids 0..4094 ; "none" = 0 =
                                                    non taggé *)
rate        ::= NUMBER "/" NUMBER? unit ;        (* "10/s" = fenêtre 1 s ;
                                                    "10/1m" ; suffixes k/m sur
                                                    le compte *)
unit        ::= "s" | "m" | "h" ;
duration    ::= NUMBER ( "s" | "m" | "h" ) ;
```

Formes acceptées pour les constructions ci-dessus (M3/M6/M8) :

    default drop;                          # racine du fichier, au plus une fois
    rule "rst"   reject tcp with tcp-reset;
    rule "adm"   reject with icmp-admin-prohibited;
    rule "syn"   drop tcp flags syn|ack;   # « | » collé au flag suivant
    rule "ping"  allow icmp type echo-request;
    rule "unr"   drop icmp type 3 code 4;
    rule "frag"  drop fragment;            # fragment non initial seulement
    rule "vid"   allow vlan 10..20;        # « vlan none » = non taggé
    rule "qinq"  allow cvlan vids;
    rule "noisy" drop from bad_hosts with log rate 10/s;
    rule "doc"   allow tcp dport 22 with comment "SSH management";

`flags` exige `tcp` et `type` exige `icmp`/`icmpv6` dans la **même
conjonction** (erreur bloquante sinon, 3.8) ; `vlan`/`cvlan` acceptent les
mêmes spécifications que les ports, bornées à 4094. `log rate` et `log` sont
un seul et même modificateur, et `comment` est unique : répéter l'un ou
l'autre = erreur ; un `comment` est borné à 128 caractères.

🔒 **Note impl.** : récursif descendant à la main suffit (≈600 lignes avec
les messages d'erreur). Pas besoin de générateur ; PEGTL acceptable en
alternative.

### 3.4 Déclarations

#### `version`
Entier (`1`, `2`, …). Première instruction optionnelle du fichier ; absente →
`1`. Sémantique de **contrat de langage** : un parseur doit rejeter tout numéro
non supporté (erreur bloquante) et tout mot-clé inconnu — pas de compatibilité
implicite descendante.

À ne pas confondre avec les **révisions** de déploiement (section 7) : le
démon attribue une révision auto-incrémentée à chaque `load` réussi et garde
l'IR des révisions précédentes. `lfwall rollback [REV]` redéploie l'IR d'une
révision antérieure — un pas de rollback est quasi instantané puisque la
génération précédente des maps est encore en mémoire (swap, section 5). Le
rollback ne réécrit **jamais** les fichiers `.fw` : il redéploie l'IR stocké.

#### `include`
Splice le contenu d'un autre fichier à cet endroit : les items libres du
fichier inclu **s'appliquent** dans le scope incluant. Chemin résolu **relatif
au fichier incluant**. Cycles = erreur ; profondeur d'imbrication ≤ 16 ;
chaque fichier ne peut être inclu qu'une fois par fichier incluant
(déduplication, inclusion idempotente).

Pattern recommandé : **un seul fichier d'entrée** (ex. `rules.fw`) qui inclut
le reste — sets, macros, bibliothèques. Un `include` n'applique que les items
libres ; les **rulesets nommés** d'un fichier inclu restent des
bibliothèques : activés seulement par `extends` ou `--root`.

#### `set`
Ensemble nommé homogène de CIDR (IPv4+IPv6 mélangés autorisés) **ou** de ports
(plages autorisées). Le type est inféré du premier élément ; toute incohérence
est bloquante. Un set vide est valide (référencé par une règle → ne matche
jamais). `dynamic` : le set vit dans une map BPF **modifiable à chaud** via la CLI
(`lfwall set add bad_ports 23` / `remove`) sans recompiler ni recharger les
règles — cas d'usage : blocklists, fail2ban, découverte de pairs. Défaut :
**statique** (figé au déploiement, reproductibilité garantie, 3.1.3) ; la
taille max est fixée au chargement et un `add` au-delà est une erreur CLI
explicite.

🔒 **Note impl.** : sets CIDR → `BPF_MAP_TYPE_LPM_TRIE` ; sets de ports →
hash. Les sets dynamiques doivent vivre dans des maps dédiées, jamais fusionnées
dans la génération des règles.

#### `macro`
Substitution **au moment du parsing**, au niveau AST (pas de texte). Paramètres
substitués dans les `NUMBER`, `STRING`, `CIDR`, `range`, `IDENT` littéraux du
corps. Règles :

- corps : uniquement des `rule_stmt` et des `macro_use` (pas de set/chain) ;
- récursion = erreur ; profondeur d'expansion ≤ 8 ;
- une macro doit être déclarée **avant** son premier usage ;
- chaque paramètre utilisé doit apparaître dans la signature (référence libre = erreur).

#### `ruleset` / `extends` — composition par héritage
Un **ruleset nommé** est un module : sets, macros, chaînes — avec héritage
multiple explicite (parents séparés par des virgules, résolus gauche→droite) :

    ruleset prod extends base, extra { … }

Trois rôles au nommage : (1) **héritage** (`extends`) ; (2) **activation /
désactivation à chaud** (D18) : `lfwall ruleset enable extra` ajoute `extra`
comme **racine additionnelle** — exactement comme si `extra` était ajouté **à
la fin** de la liste `extends` de la racine principale — puis recompile et
redéploie (swap atomique) ; `lfwall ruleset disable extra` le retire.
L'ordre d'activation est persisté et fixe l'ordre de fusion des racines
additionnelles. Seules les racines additionnelles sont désactivables :
désactiver la racine principale, ou un ruleset atteint par héritage depuis
une racine active, = erreur (il n'est pas un module autonome de la config) ;
activer un ruleset déjà atteint = sans effet (idempotent) ; (3)
**traçabilité** : chaque événement loggé et chaque compteur porte le nom du
ruleset d'origine de la règle.

Le fichier d'entrée forme lui-même un **ruleset racine implicite** (ses items
top-level). Le démon compile ce racine par défaut ; `--root prod` compile le
ruleset nommé `prod` (erreur si absent). Un ruleset jamais atteint depuis la
racine principale ni depuis une racine additionnelle active n'est **pas
compilé** : c'est une bibliothèque.

Sémantique de résolution (après include et expansion des macros) :

1. Parents résolus récursivement avant l'enfant ; chaque ruleset est résolu
   **une seule fois** (diamant autorisé, cycle = erreur).
2. **Portée** : l'enfant voit les sets/macros/chaînes de tous ses parents.
   Redéfinir un set/macro hérité = **override** (l'enfant gagne). Deux parents
   définissant le même nom avec un contenu différent, sans override enfant =
   erreur.
3. **Fusion des chaînes** de même (hook, iface) : règles de l'enfant
   **d'abord** (l'enfant affine), puis les parents **de gauche à droite**
   (`base` avant `extra`), récursivement (l'ancêtre le plus profond en
   dernier). `policy` : celle de l'enfant si déclarée, sinon celle de l'unique
   parent qui en déclare une ; **plusieurs parents avec des policies
   divergentes, sans tranchage enfant = erreur** (jamais de choix implicite).
4. **`unrule "nom";`** — statement de chaîne : retire toutes les règles
   héritées portant ce nom dans la chaîne fusionnée. Erreur si le nom
   n'existe pas dans la partie parente : une typo ne doit pas silencieusement
   neutraliser un assouplissement (échouer tôt et fort, 3.1.4).
5. Noms de règles dupliqués à travers parents = avertissement ; `unrule`
   les retire alors toutes (conséquence documentée de la fusion par nom).

#### Chaînes (anonymes et nommées)
Une **chaîne** est une liste ordonnée de règles + une `policy`, attachée à un
hook (`ingress` = XDP, `egress` = TC). Deux formes :

- **anonyme** — le hook sert d'ancre, pas de mot-clé superflu :
  `ingress on "eth0" { … }`, `egress { … }` ;
- **nommée** — `chain web_in ingress { … }` : nécessaire pour `jump`/`goto`
  (v2, décision D4) et pour être ciblée depuis Luau (section 4). Une chaîne
  nommée jamais référencée = avertissement.

`on` fixe **une ou plusieurs interfaces** — `ingress on "eth0", "tun0" { … }` ;
sans `on`, la chaîne s'attache à toutes les interfaces du hook. Un doublon
dans la liste, ou un (hook, iface) déjà couvert par une chaîne sœur, = erreur.
**`policy` est obligatoire** dans chaque chaîne (verdict
appliqué quand aucune règle ne matche).

**Nom des chaînes anonymes.** Une chaîne anonyme n'a pas de nom déclaré :
lfwall lui attribue un libellé **déterministe**, `<hook>@<iface>` —
`ingress@eth0`, `egress@tun0` — ou `<hook>` seul (`ingress`) quand la chaîne
n'a pas de clause `on` (elle couvre alors toutes les interfaces du hook). Ce
libellé est le nom de la chaîne partout où elle doit être nommée :

- `lfwall stats` : `ingress@eth0 « ssh »` pour une règle, `policy
  ingress@eth0` pour la policy (7.3) ;
- le champ `chain` des événements de `monitor` / `--jsonl` (7.3) ;
- les libellés de diff de `load --dry-run` : `ingress@eth0/ssh` ;
- le préfixe des noms de règles auto-générés `<ruleset>.<chaîne>#<index>`
  (3.6).

Une chaîne **nommée** utilise son nom déclaré (`web_in`) à la place. Le point
d'entrée Luau de la policy reste `policy_ingress` / `policy_egress` (3.6) : le
libellé `@iface` n'est pas un identifiant Luau.

**Interfaces filtrées (D17)** : lfwall n'attache ses programmes qu'aux
interfaces **couvertes par au moins une chaîne** du hook ; une chaîne sans
`on` couvre toutes les interfaces présentes au chargement **sauf `lo`**
(loopback n'est filtrée que si une chaîne la nomme explicitement). Une
interface non couverte n'est **pas filtrée** par lfwall (chemin standard du
noyau) : aucune coupure surprise d'une interface de management. Sur une
interface attachée, un paquet qui ne trouve aucune chaîne applicable reçoit
la **policy par défaut du hook : `drop` en ingress, `allow` en egress** —
fixée par lfwall, non modifiable en v1 (D8). Une interface apparue après le
chargement n'est couverte qu'au `reload` suivant (hotplug : v2).

### 3.5 Expressions de match

#### 3.5.1 Précédence
`not` > `and` > `or`. Les parenthèses sont interdites en v1 (voir 3.5.3), la
grammaire est donc non ambiguë.

#### 3.5.2 Sémantique des matchers

| Matcher | Matche | Absent = |
|---|---|---|
| `from`/`to` E | IP src/dst ∈ E (set ou CIDR) | n'importe quoi |
| `tcp`, `udp`, `sctp`… (nom IANA) | protocole exact | n'importe quel proto |
| `proto N` | protocole numérique (tout n° IANA) | — |
| `dport`/`sport` P | port ∈ P (nombre, plage, set, liste) | n'importe quel port |
| `port` P | **alias de `dport P`** : le port visé par la connexion, dans les deux hooks — `ingress { allow port 22 }` = connexions entrantes sur 22, `egress { drop port 80 }` = port 80 en sortie ; le hook est du contexte, pas un changement de champ ; les réponses d'une flow passent par `state established` ou `sport` explicite | n'importe quel port |
| `conns N/unit` | **matche si > N connexions nouvelles** dans la fenêtre glissante (granularité 1 s), **par IP source** (v1) | n'importe quoi |
| `state S` | état de la flow ∈ S | n'importe quel état |
| `len N` / `len A..B` | taille L3 **réellement reçue** (octets) — bornée par la trame elle-même, jamais la valeur déclarée par l'en-tête (`tot_len`, `payload_len`), que l'émetteur contrôle (audit S13) | n'importe quoi |

Protocoles : **tout le registre IANA** est couvert — noms usuels (`tcp`, `udp`,
`sctp`, `dccp`, `icmp`, `icmpv6`, `esp`, `ah`, `gre`, `ospf`, `vrrp`, `l2tp`…)
résolus via une table embarquée synchronisée sur l'IANA, plus `proto N` pour
n'importe quel numéro. Sur un protocole sans notion de port (icmp, esp, gre…),
`dport`/`sport`/`port` dans la même conjonction = erreur.

Contraintes bloquantes : **`dport`/`sport`/`port` exigent un protocole à
ports** (`tcp`, `udp`, `sctp` ou `dccp`) dans la même conjonction — sinon la
sémantique serait ambiguë.

**`conns` — composant temporel** : compte les **connexions nouvelles** (premier
paquet d'une 5-tuple absente des tables de flows, cf. `state` et D1-a) par IP
source, dans une fenêtre glissante de granularité 1 s ; le matcher réussit si
le compteur **dépasse** N. Usages : détection de scans (`drop tcp conns 30/s`)
et bruteforce (`inspect tcp port 22 conns 10/1m`) — même mécanique, verdict
orthogonal. Implémentation : map hash bornée, **sans éviction** (revue du
2026-11-10, D4) — à saturation, les jetons des sources déjà vues persistent ;
une source nouvelle sans jeton est traitée **au-delà du seuil audit S2 :
fail-closed** (comme nftables, « table full, dropping packet ») — la règle
`conns` continue de protéger, le paquet reçoit le verdict de la règle (aucun
jeton consommé ; la GCRA exacte par source reste applicable hors saturation).
Dépend des tables de flows (D1-a) : si indisponibles au
chargement, toute règle avec `conns` est refusée avec un diagnostic explicite.

#### 3.5.3 Restriction sur `not` (décision v1)
`not` ne s'applique qu'à **un matcher simple**, jamais à une sous-expression.
`not (tcp or udp)` = erreur de parsing. Raison : la négation générale exige une
forme normale avec compléments (`not from 10/8` = tout l'espace IPv4 moins un
CIDR), infaisable proprement avec des lookups LPM en fast path. `not from X`
est bien supporté (miss de lookup). À réévaluer si besoin réel émerge.

#### 3.5.4 Compilation des expressions
Chaque règle est convertie en **DNF** : un ensemble d'entrées (conjonctions de
matchers), chacune compilée en une `rule_value` map. `a or b` → deux entrées.
La limite DNF est de **64 conjonctions par règle** (au-delà : erreur, orienter
l'auteur vers plusieurs règles ou Luau).

### 3.6 Verdicts et modificateurs

| Action | Effet fast path |
|---|---|
| `allow` | `XDP_PASS` (ingress) — paquet accepté |
| `drop` | `XDP_DROP` silencieux |
| `inspect` | verdict du slow-path : cache LRU d'abord, sinon ring buffer |

Modificateurs (`with …`) :

- `log` — événement complet envoyé au démon (ring buffer, canal dédié) ;
  le pipeline et le format des événements vivent en 7.3 ;
- `counter` — compteur par règle dans une map de stats (implicite : **toutes les
  règles comptent** ; `counter` ne sert qu'à nommer/spécifier, supprimable) ;
- `ttl 30s` — durée de vie du verdict mis en cache pour `inspect` ;
- `on-miss drop` — verdict provisoire appliqué au paquet qui déclenche une
  remontée pendant que le démon décide ; défaut `drop` (fail-closed : un SYN
  perdu est retransmis, le démon n'a jamais le droit de ralentir le fast
  path) ; `on-miss allow` (fail-open) = avertissement ;
- `limit 10/s` — token bucket **par règle** : dans le budget, la règle matche ;
  au-delà, la règle est **non-matchante** et l'évaluation continue sur les règles
  suivantes (sémantique nftables, pas un drop). Nota : chaque entrée DNF d'une
  règle partage le même bucket.

**Policies** (verdict par défaut d'une chaîne, 3.4) : `allow`, `drop` ou
`inspect`. `policy inspect` **exige `with limit …`** : une policy inspect non
plafonnée enverrait au démon tout le trafic résiduel — DoS garanti. Son point
d'entrée est la fonction `policy_<chaîne>` (chaînes anonymes :
`policy_ingress` / `policy_egress`), cf. 4.1. Une (interface, hook) sans
chaîne reste sur les défauts fixes du hook (`drop` ingress / `allow`
egress), non modifiables v1 (D8).

**Noms et logs** : chaque événement (`log`, `inspect`, compteurs) porte
(ruleset, chaîne, nom de règle, `rule_id`, `loc`). Une règle sans nom reçoit un
nom **auto-généré déterministe** — `<ruleset>.<chaîne>#<index fusionné>` — pour
que les logs restent corrélables ; l'index étant sensible à l'ordre de fusion,
**nommer explicitement toute règle destinée à être loggée** (doublons de noms =
avertissement, le `rule_id` désambiguïse).

#### Mécanique d'`inspect` (slow-path)

`inspect` est un verdict **différé** : la règle matche avec ses conditions
(ex. `rule "foo" inspect tcp port 22 conns 10/1m;`), le paquet devient
**candidat** et l'évaluation continue — le slow-path ne s'exécute que si
aucune règle concrète (`allow`/`drop`) n'a déclenché avant la fin de la
chaîne (3.7). Le verdict du candidat se calcule ainsi :

1. **Fast path** : lookup dans la **cache LRU des verdicts**, clé = 5-tuple
   (proto, src, dst, sport, dport) **plus le site d'attachement (ifindex,
   hook)** : un verdict appris sur une interface n'est jamais servi sur une
   autre interface ni sur l'autre hook, même pour la même 5-tuple (S1 —
   confusion de politique inter-interfaces). Hit non expiré → verdict appliqué
   immédiatement ; la VM Luau n'est jamais impliquée. Miss → étape 2.
2. **Remontée** : le paquet reçoit le verdict provisoire `on-miss` (défaut
   `drop`, fail-closed), puis un événement part sur le ring buffer :
   `{rule_id, hook, ifindex, slice du paquet ≤ 256 o, timestamp}`.
3. **Démon** : re-parse L3–L7 en un objet `pkt` imbriqué (cf. 4.2), puis
   appel du **point d'entrée** : la fonction Luau **portant le nom de la
   règle** (règle `bf_ssh` → `bf_ssh(pkt)`), sous budget CPU (50–100 ms).
   La fonction est **toujours compilée en code natif** (Luau CodeGen,
   optimisation niveau 2) — aucun chemin interprété ; plateforme sans
   support codegen = erreur au chargement. Exception, timeout ou retour
   `nil` (pas d'avis) → verdict = policy de la chaîne + alerte.
4. **Mise en cache** du verdict (`allow`/`drop`) avec TTL (`with ttl`,
   défaut 30 s, TTL fixe depuis la décision : à expiration, un paquet
   remonte et la décision est recalculée).
5. **Résilience** : démon down → les verdicts cached continuent d'être
   servis, les miss restent sur le verdict `on-miss`. Le programme XDP
   n'attend jamais le démon.
6. **Anti-abus** : ring buffer en mode écrasement (les pertes sont comptées
   et exposées dans les stats) ; `with limit` sur une règle inspect plafonne
   le taux de **remontées**, pas les hits de cache ; règle `inspect` sans
   `with limit` = avertissement, `policy inspect` sans `with limit` = erreur.

#### Latence et parallélisme (architecture)

- **Fast path (noyau)** : le scan de la chaîne est un parcours borné
  **séquentiel** — contrainte du verifier eBPF, non négociable. Le
  déferrement d'`inspect` (3.7) garantit que ce scan ne mène jamais à un
  appel externe.
- **Slow path (démon)** : pool de workers — les événements du ring buffer
  sont évalués **en parallèle** (une VM Luau par worker, bytecode/codegen
  partagés en lecture seule), le cache LRU servant la majorité des flux.
- **Reload** : chaque ruleset est parsé **en parallèle**, chaque fonction
  d'inspection compilée (`luau_compile` + CodeGen) **en parallèle**, avec
  **annulation partagée** : le premier diagnostic bloquant annule tout le
  lot — aucun travail gaspillé, reload au plus vite.
- **Annulation à chaud** : un hot-reload **interrompt** les inspections en
  vol (interrupt + budget) au lieu d'attendre leur terme ; les verdicts
  cachés de l'ancienne génération sont invalidés par le swap (section 5).

### 3.7 Sémantique d'évaluation

```mermaid
flowchart TD
  P["Paquet sur iface+hook"] --> C{"Chaîne attachée ?"}
  C -- non --> DENY["hook par défaut : drop (ingress) / allow (egress)"]
  C -- oui --> R["Règle i (ordre de fusion)"]
  R --> M{"Matche ?"}
  M -- "non" --> NEXT{"i < dernière ?"}
  M -- "oui + limit épuisée" --> NEXT
  M -- "allow / drop" --> V["verdict final — scan stoppé"]
  M -- "inspect (1er match)" --> MARK["candidat inspect — scan continue"]
  MARK --> NEXT
  NEXT -- oui --> R
  NEXT -- non --> CAND{"candidat inspect ?"}
  CAND -- non --> POL["policy de la chaîne"]
  CAND -- oui --> CACHE{"cache LRU hit ?"}
  CACHE -- oui --> CV["verdict du cache"]
  CACHE -- non --> RB["on-miss + ring buffer → fonction Luau"]
```

1. **Routage (ingress, 3.11)** : la table de routes est évaluée **avant**
   les chaînes (indépendamment de l'ordre du fichier), sur les interfaces
   d'arrivée de son routeset (`on`). La première route matchante **marque**
   le paquet (interface de sortie + next-hop) sans l'arrêter ; l'évaluation
   continue dans les chaînes.
2. Un paquet n'est évalué que par **une** chaîne (hook + iface la plus
   spécifique ; conflit de deux chaînes sur le même couple = erreur de
   validation).
3. Les règles sont évaluées **dans l'ordre de fusion** (post-expansion
   macros/includes ; chaînes héritées : enfant d'abord, parents
   gauche→droite, cf. 3.4).
4. **Verdicts concrets (`allow`/`drop`) : la première matchante l'emporte et
   stoppe le scan.**
5. **`inspect` ne stoppe pas le scan** : le premier match inspect est
   enregistré comme **candidat**, l'évaluation continue. Un verdict concret
   plus loin l'emporte toujours — les règles inspect sont de facto le
   **dernier recours** de la chaîne, et le slow-path ne se produit que si
   rien d'autre n'a déclenché.
6. Fin de scan, dans l'ordre : verdict concret → appliqué ; candidat inspect
   → mécanique d'`inspect` (3.6) ; sinon → `policy` de la chaîne
   (obligatoire : jamais implicite).
7. **Application du verdict d'acceptation** : route marquée (1) →
   **redirection** vers l'interface/next-hop ; aucune route → `XDP_PASS`
   (routage standard du noyau). Un `drop` ne redirige jamais.
8. Une règle sans condition matche tout (valide — utile pour
   `rule "catch-all" drop;`).
9. Plusieurs matchs inspect : seul le **premier** (ordre de fusion) devient
   candidat — un `rule_id` par événement, une fonction d'entrée unique.

### 3.8 Validation et limites

Bloquant au chargement :

- set référencé inexistant ou déclaré après usage ;
- set non homogène ; plage avec `lo > hi` ; `dport`/`port` sans protocole à
  ports dans la conjonction ; `policy inspect` sans `with limit` ;
- `not` sur une sous-expression ; DNF > 64 conjonctions ;
- macro : arité incorrecte, récursion, paramètre libre, profondeur > 8 ;
- include : cycle, profondeur > 16, fichier introuvable ;
- chaîne : `policy` absente, doublon d'interface dans la clause `on`, deux
  chaînes **sœurs** sur le même (hook, iface) —
  la fusion parent↔enfant est légale, cf. 3.4 —, > 4096 règles post-fusion ;
- ruleset : parent inconnu, cycle d'`extends`, conflit set/macro non résolu par
  l'enfant, policies parentales divergentes non tranchées, `unrule` sans cible,
  `--root` introuvable ;
- règle avec `conns` alors que les tables de flows sont indisponibles (D1-a) ;
- nom de règle `inspect` qui n'est pas un identifiant Luau valide (`-` interdit
  — suggestion `_`) ; règle ou policy `inspect` sans fonction Luau
  correspondante au chargement — et réciproquement : fonction d'inspection
  sans règle (liaison statique, 4.1) ;
- route : sans `via` ni `via` par défaut de routeset effectif ; `via` pas en
  dernière position ; matcher `conns` ou modificateur `with` ;
  route dans un `ruleset` ou chaîne dans un `routeset` ; routeset : cycle
  d'`extends`, parent inconnu, `unroute` sans cible ;
- set > 65 536 éléments ; identifiant dupliqué (set/macro/chaîne) ;
- version non supportée ; mot-clé inconnu (mode strict).

Avertissement seulement :

- règle inatteignable (règle précédente inconditionnelle) ;
- `policy … with log` sans `with limit` — même risque de volume que
  policy inspect (3.6) ;
- nom de règle dupliqué dans une chaîne ; `limit` sur une règle `allow` en ingress
  (souvent une confusion) ; set vide référencé.

Erreurs : toutes au format `fichier:ligne:colonne — code — message`, en français,
avec suggestion quand possible (`'tcpx' → vouliez-vous 'tcp' ?`). Le parseur
continue après une erreur et rapporte jusqu'à 20 diagnostics par fichier
(friendly tests/LSP).

### 3.9 Exemple complet

```ruby
# edge.fw — configuration d'un routeur d'entrée
version 1;

include "sets/office.fw";

set admin_nets   = { 10.0.0.0/8, 192.168.1.0/24 };
set dns_servers  = { 10.5.0.53/32, 2001:db8::53/128 };
set bad_ports    = { 23, 2323, 31337 } dynamic;

macro allow_svc(svc_port) {
    rule allow tcp dport svc_port;
}
macro allow_from(nets) {
    rule allow from nets;
}

# routage avant pare-feu (3.11) — routeset implicite racine
# (via toujours en dernier ; gateway juste avant)
route "mgmt-via-vpn"  from 10.0.0.0/8 to 172.16.0.0/12 via "tun0";
route "default"       to any gateway 203.0.113.1 via "eth0";

ingress on "eth0" {
    policy drop;

    # couche 3/4 de base
    # mise en page libre : la grammaire ignore les fins de ligne
    rule "mgmt-ssh"
        allow tcp
        from admin_nets
        dport 22;
    rule "http"        allow tcp dport {80, 443};
    rule "no-telnet"   drop tcp dport bad_ports;
    rule "icmp"       allow icmp with limit 10/s;

    # expressions booléennes — parenthèses interdites en v1 (3.5.1) :
    # on décompose
    rule "vpn"        allow udp dport 1194;
    rule "vpn-tcp"    allow tcp dport 1194;
    rule "dns-in"     allow udp and from admin_nets and dport 53;
    rule "big-icmp"   drop icmp and len 1024..65535;

    # composant temporel : scan → drop direct ; bruteforce → inspection
    rule "scan"       drop tcp conns 30/s;
    rule "bf_ssh"     inspect tcp port 22 conns 10/1m with ttl 1m;

    # stateful : réponses sorties par ce routeur
    rule "established" allow state established | related;

    # flux à examiner en Luau
    rule "dns_odd"     inspect udp port 53 with ttl 30s, log;
    rule "tls_nonstd"  inspect tcp dport 8443 with ttl 1m;

    # généré par macro
    allow_svc(9418);            # git
    allow_from(admin_nets);     # tout protocole depuis l'admin
}

egress on "eth0", "tun0" {
    policy allow;
    rule "no-bogons" drop not to admin_nets and tcp dport 179;
}
```

🔒 **Note impl.** : l'exemple doit être le premier test d'intégration du
parser (golden file : texte → IR → JSON attendu).

Exemple d'héritage — déploiement du module `prod` via `--root prod` :

```ruby
# lib/base.fw — bibliothèque de base
ruleset base {
    set admin_nets = { 10.0.0.0/8 };

    ingress on "eth0" {
        policy drop;
        rule "ssh"     allow tcp from admin_nets dport 22;
        rule "estab"   allow state established | related;
        rule "http"    allow tcp dport {80, 443};
    }
}

# prod.fw — durcissement spécifique par héritage
version 1;
include "lib/base.fw";

ruleset prod extends base {
    set vpn_nets = { 10.9.0.0/16 };

    ingress on "eth0" {
        # règles enfant AVANT celles de base (l'enfant affine) :
        rule "vpn"    allow udp from vpn_nets dport 1194;
        unrule "http";                 # pas de web public sur ce routeur
        # policy héritée de base — pas besoin de la réécrire
    }
}

# lfwall load prod.fw --root prod
```

### 3.10 Du DSL vers l'IR (aperçu)

`parser` produit un `RuleSet` (déjà défini au design) enrichi :

```cpp
namespace fw::ir {

struct Match {
    // désérialisé de la DNF : conjonction de conditions élémentaires
    std::optional<CidrSet> from, to;      // set ou CIDR unique
    std::optional<ProtoSpec> proto;       // valeur ou négation
    std::optional<PortSet>  dport, sport;
    std::optional<u32>     state_mask;
    std::optional<LenRange> len;
};

struct Rule {
    std::string  name;                    // auto-généré si absent
    Verdict      verdict;
    std::vector<Match> dnf;               // OR des conjonctions
    Modifiers    mods;                    // log, ttl, limit (bucket params)
    SourceLoc    loc;                     // fichier:ligne:col (après expansion :
};                                       // position d'usage de la macro, pas de la décl)
} // namespace fw::ir
```

L'IR n'a plus qu'une source : le DSL. Luau ne construit **pas** de règles —
il ne fournit que les fonctions d'inspection (section 4). Le validateur et le
compilateur maps n'ont pas à connaître la provenance.

### 3.11 Le `routeset` — routage avant pare-feu

Un **routeset** est le parallèle du ruleset pour le **routage** : même
système de module — héritage multiple `extends` (gauche→droite, fusion
enfant d'abord), `unroute "nom"` pour retirer une route héritée,
activation/désactivation à chaud, traçabilité par nom. **Pas de Luau** :
aucun verdict `inspect`, aucune fonction — le routage est purement statique,
ça fait moins de sens en dynamique.

    routeset edge_routes via "eth0" extends base_routes {
        route "vpn-lan"  from 10.0.0.0/8 to 192.168.0.0/16;  # via "eth0" implicite
        route "default"  to any gateway 203.0.113.1;          # idem
    }

**En-tête du module** : `routeset NAME [on …] [via …] [extends …] { … }` —
`via "eth0"` fixe l'**interface de sortie par défaut** des routes du module
(héritée en cascade : l'enfant prime, sinon premier parent gauche→droite qui
en déclare une ; une route sans `via` résolu = erreur) ; `on "eth0", "tun0"`
fixe les **interfaces d'arrivée** (défaut : toutes).

**Syntaxe d'une route** : `route "nom" <matchers> [gateway IP] [via "if"];`
— `via` est **toujours le dernier élément**, `gateway` juste avant.

- **Routage entre interfaces** : pas « deux `via` » — l'interface
  d'**arrivée** est le point d'attache (`on`), l'interface de **sortie** le
  `via` :

      # tout trafic entrant par eth0 vers 10.9/16 sort par tun0
      routeset vpn_in on "eth0" via "tun0" {
          route "to-lan" to 10.9.0.0/16;
      }

- **Routage par port** : couvert par les matchers
  (`route "alt-http" tcp port 8080 via "srv";`). Rediriger *vers* un autre
  port (translation, DNAT) = NAT : **hors périmètre v1** (cf. 1, D15).
- **Ordre du fichier ≠ ordre d'application** : les routes sont **toujours**
  évaluées avant les chaînes, quelle que soit leur position dans le fichier.
  L'ordre du fichier n'affecte que la fusion *au sein* de chaque table
  (routes entre routes, règles entre règles).
- **Portée** : un routeset voit les sets/macros du scope fichier + de ses
  parents routesets.
- **Évaluation** : **avant** les chaînes pare-feu (3.7.1), sur les
  interfaces d'arrivée du routeset ; première route matchante l'emporte
  (ordre de fusion) et **marque** le paquet — ni arrêté ni redirigé
  immédiatement. Une route sans condition matche tout (route par défaut).
- **Application** : à l'issue des chaînes, un verdict d'acceptation
  (`allow`, ou `inspect` résolu ok) applique la route marquée — redirection
  (`bpf_fib_lookup` + réécriture L2 + `bpf_redirect`) ; `drop` → jamais
  redirigé. **Aucune route matchée → routage standard du noyau**
  (`XDP_PASS`) : pas de notion de policy pour le routage.
- **Racine** : les `route` au niveau fichier forment le routeset implicite
  (racine par défaut) ; `--routeset NAME` sélectionne un routeset nommé
  (7.1).
- **Matchers autorisés** : `from`, `to`, `proto`, `dport`/`sport`/`port`,
  `len`, `state`. Interdits : `conns`, tous les modificateurs `with`.
- **Gateway** : `gateway IP` fixe le next-hop, résolu en MAC au chargement
  (table voisins) — échec = erreur de chargement avec diagnostic (D13 :
  re-résolution dynamique). Sans `gateway`, le next-hop est résolu par la
  FIB sur l'interface de sortie.
- Routage sur le hook egress : v2 (D14).

---

## 4. API Luau — points d'entrée d'inspection

### 4.1 Contrat du script

- Le fichier Luau (typage `--!strict` obligatoire) définit **une fonction par
  règle `inspect`, portant le nom exact de la règle** : c'est le point
  d'entrée, avec un unique paramètre `pkt`. La correspondance est **vérifiée
  au chargement** (liaison statique) : règle sans fonction = erreur, fonction
  sans règle = erreur (3.8).
- **Aucune API de construction de règles** : le DSL (sets, macros) est
  l'unique source de règles — un `fw.chain` est explicitement exclu (D11).
- `policy inspect` : fonction `policy_<chaîne>` (chaînes anonymes :
  `policy_ingress` / `policy_egress`).
- **Toujours compilé, jamais interprété** : bytecode compilé avec
  `optimizationLevel 2` (`luau_compile`), puis **code natif** via Luau
  CodeGen. Plateforme sans support codegen = erreur au chargement, pas de
  fallback interprété.
- Budget CPU par appel (50–100 ms) ; exception ou timeout → verdict = policy
  de la chaîne + alerte. **Retour : booléen** — `true` = **drop**, `false` =
  **ok** (allow) ; absence de retour ou valeur non booléenne = pas d'avis →
  policy de la chaîne + avertissement (filet de sécurité runtime, malgré
  `--!strict`).

### 4.2 L'objet `pkt` (objet d'objets, pré-parsé par le démon)

Le démon parse L2–L7 et construit un objet imbriqué ; `header` et `body`
exposent le brut (`buffer`) — la fonction ne parse rien, sauf si elle descend
plus loin que le L7 reconnu.
Champs L7 best effort : présents seulement si parsables.

**Pourquoi `buffer` pour `header`/`body`** : c'est le type Luau le plus
efficace *et sûr* pour du binaire — taille fixe, pas d'internage, pas
d'encodage (`string` est hostile au binaire : immuable, internée, copie à
chaque opération). La copie (≤ 256 o) se produit **une seule fois par
remontée** (miss de cache — une fois par flow, pas par paquet), négligeable
devant le coût du slow-path ; un zéro-copy par userdata n'apporterait rien à
cette échelle et affaiblirait la sandbox. Les champs L7 parsés
(`dns.qname`, `tls.sni`…) évitent de toucher au buffer dans la majorité
des règles.

```lua
type Pkt = {
    hook: "ingress" | "egress",
    iface: string,                 -- "eth0"
    len: number,                   -- taille L3 réelle reçue, bornée par la trame
                                   -- (S13 : jamais la valeur déclarée par l'en-tête)
    rule: string,                  -- nom de la règle déclenchée
    eth: { src: string, dst: string,   -- L2 (Ethernet en v1) : MAC "aa:bb:…"
           vlan: number? },            -- VLAN ID si présent
    ip: {
        src: string, dst: string,   -- notation standard, v4 ou v6
        proto: string,             -- "tcp", "udp", "icmp", "icmpv6"…
        frag: boolean,
    },
    tcp: { sport: number, dport: number,
           flags: string, seq: number, ack: number }?,   -- "SYN", "ACK"…
    udp: { sport: number, dport: number }?,
    icmp: { typ: number, code: number }?,
    dns:  { qname: string, qtype: number,
            is_response: boolean }?,          -- trafic port 53
    tls:  { sni: string?, version: string? }?,
    http: { method: string?, host: string?,
            path: string? }?,
    header: buffer,               -- en-têtes bruts L2+L3+L4 tels que reçus
    body: buffer,                 -- payload brut après l'en-tête L4,
                                   -- borné par la slice remontée (≤ 256 o ;
                                   -- dimensionnée avec le ring buffer, sect. 5)
}

-- Exemple : règle  rule "bf_ssh" inspect tcp port 22 conns 10/1m;
function bf_ssh(pkt: Pkt): boolean
    if pkt.tcp and pkt.tcp.flags == "SYN" and pkt.ip.src:sub(1, 4) ~= "10.0" then
        return true     -- drop
    end
    return false        -- ok
end
```

### 4.3 Accès aux sets DSL (D6)

Le script accède aux sets par `fw.set(nom)` :

```lua
local bad = fw.set("bad_ports")
if bad:contains(pkt.tcp.dport) then return true end    -- tout set : lecture
fw.set("blocklist"):add(pkt.ip.src, 600)               -- set dynamic : ajout, TTL (s) optionnel
fw.set("blocklist"):remove(pkt.ip.src)                 -- set dynamic : retrait
```

- `contains` est disponible sur **tout** set de la config compilée (CIDR :
  adresse texte ; ports : nombre).
- `add` / `remove` uniquement sur un set **`dynamic`** — mêmes maps et même
  sémantique que `lfwall set add/remove` (7.2), y compris l'expiration ;
  sur un set statique : erreur Luau → pas d'avis (4.1). Les sets statiques
  restent figés (reproductibilité, 3.1.3).
- Un nom inconnu de la config est une erreur **au chargement** quand il est
  littéral (`fw.set("…")`), à l'exécution sinon.
- Les modifications passent par le processus privilégié (section 8) qui
  revalide le set et l'élément ; le worker Luau n'a aucun accès direct aux
  maps.

## 5. IR & maps BPF

Le layout champ par champ fait foi dans `src/xdp/abi.h` (`LFW_ABI_VERSION`,
incrémenté à chaque changement incompatible) ; cette section fixe la
structure (D19).

### 5.1 Générations : map-in-map

- Chaque famille de maps **compilées** (chaînes, entrées DNF, limites, sets
  CIDR, sets de ports, routes) est une `BPF_MAP_TYPE_ARRAY_OF_MAPS` à **deux
  slots** (génération 0/1) ; chaque slot référence une map interne.
- `lfw_active` (`ARRAY[1]`) contient la génération active.
- **Reload** : le démon crée des maps internes **neuves, dimensionnées au
  contenu** de la nouvelle génération, les remplit, les insère dans le slot
  inactif de chaque famille, puis écrit `lfw_active` — **le swap est une
  seule écriture**. Les maps internes de l'avant-dernière génération sont
  libérées au remplacement suivant.
- **Rollback d'un pas** : la génération précédente étant encore en place,
  il suffit de réécrire `lfw_active` (quasi instantané, 3.4) ; au-delà, l'IR
  stocké est recompilé dans le slot inactif.
- Le programme lit `lfw_active` **une fois par paquet** : un paquet est
  toujours évalué entièrement par une seule génération.

### 5.2 Maps hors génération

| Map | Type | Rôle |
|---|---|---|
| sets `dynamic` (CIDR / ports) | LPM trie / hash | modifiés à chaud (7.2, 4.3) ; valeur = expiration |
| cache des verdicts inspect | LRU hash (5-tuple + ifindex, hook — v8) | valeur = verdict, expiration, génération (invalidé au swap) ; verdict scoping par site d'attachement (S1) |
| flows | hash borné, jamais évincé | `state` / `conns` (6.2) |
| compteurs `conns` | hash borné (IP source) | seaux horodatés 1 s (3.5.2) |
| état des `limit` | array partagé | GCRA : temps d'arrivée théorique par règle, mis à jour par compare-and-swap — la limite est par règle, pas par CPU |
| stats | per-CPU hash | compteurs par `rule_id` et par policy |
| événements | ring buffer | `log` / `inspect` (7.3) ; pertes comptées |

### 5.3 Sets et entrées

- Une règle = une entrée par conjonction de sa DNF, contiguës ; chaque
  entrée porte le `rule_id` (unique par génération).
- Sets CIDR : un LPM trie par génération ; la clé est préfixée par l'id du
  set (le préfixe LPM couvre id + famille + adresse), un seul lookup par set.
- Sets de ports statiques : bitmap de 65 536 bits par set, hash
  `{id, mot}` → 64 bits, seuls les mots non nuls stockés (≤ 1024 entrées
  par set, quelle que soit la taille des plages) ; une plage unique est
  inline dans l'entrée (pas de lookup). Sets de ports dynamiques : hash
  `{id, port}` (expiration par élément).
- `limit N/fenêtre` : GCRA en arithmétique entière (intervalle = fenêtre / N,
  rafale de N) ; exact de `1/h` à des millions par seconde.
- Littéraux multiples (`{80, 443}`, `any`) = sets anonymes de la génération.

## 6. Programme XDP

Plan du reste de la section : algorithme de lookup exact, conntrack minimal
pour `state` (decision ouverte ci-dessous), ring buffer, checksum/parse
L3-L4, vérification.

### 6.1 Chargement NIC (smart NIC) — opportuniste, le noyau fait foi

Le programme XDP **reste attaché au noyau et fait foi**. Une smart NIC n'est
jamais qu'un **accélérateur** : lfwall tente, en best-effort, d'y devancer
des verdicts au plus près du câble. Pas d'offload XDP matériel en v1 — le
programme générique (LPM, ring buffer, flows) dépasse l'environnement BPF
restreint des NICs qui le proposent ; lfwall utilise les **filtres de flux
matériels** (classification RX / flower, à la nftables).

- **Opportuniste par défaut** : tentative automatique quand le pilote annonce
  le support ; non-support ou échec d'insertion → **dégradation silencieuse**
  au noyau seul, visible dans `status` (`nic: degraded`). Un `load` n'échoue
  **jamais** à cause de la NIC.
- **Le noyau ré-évalue toujours la chaîne complète** pour tout paquet qui
  passe la NIC : l'offload ne fait que devancer des verdicts *certains*, la
  sémantique first-match reste celle du noyau (3.7). Un retrait de filtres
  (unload, échec, reload en cours) ne crée donc **jamais de trou de
  sécurité** — seulement une fenêtre de performance.
- **Éligibilité v1** : matchers L3/L4 statiques uniquement (`from`, `to`,
  `proto`, `dport`/`sport`/`port`, `len`), sets **statiques** seulement ;
  pas de `state`, `conns`, `limit`, `log`, `inspect`, ni Luau. Les règles
  éligibles doivent former un **préfixe contigu** de la chaîne fusionnée :
  la première règle non éligible **arrête le préfixe** — rien après elle ne
  descend (préserver l'ordre first-match, point suivant).
- **Ordre matériel** : les filtres du préfixe sont installés **avec l'ordre
  fusionné** (priorités/location) — un `allow` antérieur « fait passer au
  noyau » et protège le paquet des drops postérieurs, exactement comme en
  3.7. Pilote sans ordre garanti → pas d'offload du tout, pas de devinette.
- **Compteurs** : les paquets devancés ne traversent pas les maps de stats —
  compteurs des règles offloadées = trafic **vu par le noyau** ; `stats`
  marque ces règles (`nic`) et `status` avertit « compteurs partiels ».
  Synchronisation via les compteurs matériels : v2 (D16).
- **Reload** : les filtres NIC sont **réécrits à chaque génération** (vidage
  puis réinsertion, best-effort) ; le swap noyau reste atomique (section 5)
  et la fenêtre non-atomique de la NIC est inoffensive (point 2).

**CLI** : `lfwall load … [--offload=auto|off]` (défaut `auto`) ; `lfwall
check` rapporte l'éligibilité par interface (longueur du préfixe
descendable) sans rien toucher.

### 6.2 Table de flows — `state` et `conns` (D1 : option a)

XDP ne peut pas lire conntrack : lfwall tient sa **propre table de flows**
BPF, hash borné et **jamais évincé** (revue du 2026-11-10, D4 : une saturation
par flows usurpées ne doit pas casser les connexions établies — à saturation
les nouvelles créations échouent et le trafic inconnu retombe en `new`),
indépendante de nf_conntrack.

- **Clé** : 5-tuple **canonique** (extrémités ordonnées), pour qu'aller et
  retour d'une même flow partagent l'entrée ; la valeur mémorise le sens
  d'origine, l'état et l'horodatage du dernier paquet.
- **Alimentation** : par le hook **TC egress** (connexions sortantes : leurs
  réponses deviennent `established`) et par **XDP ingress**, sur toute
  acceptation **définitive** (verdict `allow`, policy `allow`, verdict
  inspect `allow` servi par le cache). Un `drop` ne crée jamais de flow, ni
  un `on-miss allow` (provisoire : la décision appartient au démon), ni un
  paquet `invalid` ou `related`. Le TC egress est attaché aux interfaces
  filtrées en ingress et à celles qui portent une chaîne `egress`.
- **États** : `new` = premier paquet d'une 5-tuple absente, et paquets de
  l'initiateur tant que l'autre extrémité n'a pas répondu (comme
  conntrack) ; `established` = flow vue dans les deux sens ; `related` =
  erreur ICMP/ICMPv6 (types 3, 4, 5, 11, 12 / 1–4) dont l'en-tête cité
  correspond à une flow connue ; `invalid` = TCP sans flow qui n'est pas un
  SYN seul (ACK, SYN+ACK, RST…), ou erreur ICMP sans flow.
- **ICMP echo** : l'identifiant tient lieu de ports (`sport` = `dport` =
  id), requête et réponse partagent la flow.
- **Fragments** non initiaux — **décision S11** (audit D21, défaut « à la
  nftables », politique **sans réassemblage**) : sans en-tête L4 (ou, en v6,
  sans parcours fiable de la chaîne d'extensions), ils arrivent au matcher
  avec des **ports nuls** (et, en TCP, sans SYN → classés `invalid`). La
  table de flows n'ayant aucune entrée pour eux, **toute politique qui
  repose sur `state` les rejette** (`policy drop` les tombe, une règle
  `state established` ne les sauve pas — c'est le breakage silencieux de
  conntrack-réassemblage que le défaut nftables assume). Ils ne passent
  donc qu'avec une règle **`fragment`/`not fragment` explicite** (ou une
  règle large sans conjonction de ports, équivalent nftables
  `meta l4proto`). Le choix de l'option (i) plutôt que la clé de flux
  (src, dst, id) de l'option (ii) : zéro map et zéro état noyau
  supplémentaires pour un cas que le drop par défaut couvre déjà
  (fail-closed).
- **Expiration** : TCP établi 2 h, TCP en fermeture (FIN/RST vus) 30 s, UDP
  et autres 60 s, vérifiée au lookup. Table hors génération (5.2) : un
  reload n'oublie pas les connexions en cours.
- **`conns`** : compté par (règle, IP source) avec le même mécanisme que
  `limit` (GCRA, 5.3) : chaque paquet `new` avance d'un intervalle
  fenêtre / N ; le matcher réussit quand l'avance dépasse la fenêtre, c.-à-d.
  au-delà de N créations en rafale. Une seule valeur par source quelle que
  soit la fenêtre (`10/1m` comme `100/1h`). Par rapport à une fenêtre
  glissante stricte, un dépassement est oublié plus vite (le budget se
  recharge en continu au rythme N / fenêtre).
- **Egress** : un paquet sortant que le parseur ne sait pas lire passe
  (défaut egress = allow ; le trafic local n'est pas une frontière de
  confiance en v1) — à l'inverse de l'ingress, fail-closed.
- **Attachement egress** : TCX en priorité (noyau ≥ 6.6, intégré : ni
  qdisc ni module), lien épinglé dans le bpffs de lfwall — remplacement
  atomique du programme au reload, détachement par suppression de
  l'épingle. Repli sur un filtre clsact (module `sch_ingress`) pour les
  noyaux plus anciens. Un noyau mis à jour sans redémarrage (modules du
  noyau en cours absents de `/lib/modules`) ne gêne donc que ce repli, et
  l'erreur le diagnostique explicitement.
- **Indisponibilité** (TC egress non attachable) : le chargement échoue si
  la configuration utilise `state`, `conns` ou des chaînes `egress` ; sinon
  il reste valide sans suivi de flows.

## 7. CLI du démon (`lfwall`)

Principes : tout est scriptable (`--json`), chaque commande mutante est
**idempotente** et validée avant exécution ; diagnostics sur stderr au format
`fichier:ligne:col — code — message` (3.8).

Codes de sortie (stables, utilisables en script) :

| Code | Sens |
|---|---|
| `0` | succès |
| `1` | échec : configuration invalide, erreur d'exécution, démon injoignable |
| `2` | usage : arguments de ligne de commande invalides |
| `3` | **réservé** (fonctionnalité non implémentée) — aucune commande ne le renvoie depuis M4 ; le code reste réservé pour ne pas être réaffecté |

### 7.1 Chargement & cycle de vie

| Commande | Effet |
|---|---|
| `lfwall check <f.fw> [--root R] [--routeset RS]` | compile + valide, ne déploie rien ; résumé (chaînes, règles, routes, fonctions, éligibilité offload 6.1) |
| `lfwall load <f.fw> [--root R] [--routeset RS] [--dry-run] [--offload=auto\|off]` | déploie atomiquement (nouvelle révision, 3.4) ; `--dry-run` = check + diff (règles/routes ajoutées/retirées vs révision active) ; `--offload` pilote l'offload NIC (6.1, défaut `auto`) |
| `lfwall reload` | recharge le dernier fichier chargé (équivalent SIGHUP) |
| `lfwall rollback [REV]` | redéploie l'IR d'une révision (défaut N-1, cf. 3.4 `version`) |
| `lfwall unload [--force]` | détache XDP/TC, libère les maps |
| `lfwall status` | révision active, générations, uptime, diagnostics, niveau de chargement par interface (kernel / nic, 6.1) |

`--root` sélectionne le ruleset racine (3.4) ; `--routeset` le routeset
racine (3.11) — sans lui : routeset implicite du fichier.

`--script <f.luau>` (`check` et `load`) désigne le script d'inspection Luau
(section 4). **Défaut** : le fichier d'entrée avec son extension remplacée par
`.luau` — `rules.fw` → `rules.luau` — **retenu seulement s'il existe** ; sinon
aucun script n'est chargé, et toute règle ou policy `inspect` échoue alors au
chargement (fonction d'inspection absente, 3.8). Le script effectivement
retenu est rappelé par `check` (`script : …`, ou `aucun`).

`lfwall status` affiche notamment le **niveau de chargement** de chaque
(interface, hook) — où les règles s'appliquent réellement :

    $ lfwall status
    révision 12 · génération 3 · uptime 4h02m · root=prod

    interface  hook     chargement
    eth0       ingress  kernel: XDP native (drv) + nic: 6/21 règles devancées
    eth0       egress   kernel: TC · nic: non supporté
    tun0       ingress  kernel: XDP native (drv) · nic: non demandé
    wg0        ingress  kernel: XDP generic (skb) · nic: degraded (insertion refusée)

Niveaux : `kernel` = programme attaché (XDP native/`drv`, generic/`skb`,
TC en egress) ; `nic` = `N/M` règles devancées / éligibles (6.1), `non
supporté` (pilote sans flow offload), `non demandé` (`--offload off`) ou
`degraded` (tentative échouée). En `--json` (schéma versionné, 7.4) :
par interface, `"offload": {"supported", "requested", "eligible",
"installed"}`.

### 7.2 Modules & sets dynamiques

| Commande | Effet |
|---|---|
| `lfwall ruleset list` / `lfwall ruleset enable NAME` / `lfwall ruleset disable NAME` | racines additionnelles (3.4, D18), ordre d'activation persisté ; `list` indique racine / active / héritée / bibliothèque |
| `lfwall routeset list` / `enable` / `disable NAME` | idem pour les routesets (3.11) |
| `lfwall set add NAME <elem> [--timeout 30s]` | set dynamique ; `--timeout` = expiration automatique (fail2ban-style), vérifiée au lookup + reaper |
| `lfwall set remove NAME <elem>` / `lfwall set flush NAME` | retrait d'un élément / vidage |

`set add` sur un set non `dynamic` = erreur explicite (3.4).

### 7.3 Observabilité

| Commande | Effet |
|---|---|
| `lfwall monitor` | flux temps réel : logs, verdicts inspect, pertes ring buffer ; filtres `--chain`, `--rule`, `--ruleset` ; `--jsonl` |
| `lfwall stats` | compteurs par règle/chaîne et hits de policy par (interface, hook), hits cache, remontées, redirections par route |
| `lfwall version` | version lfwall + version DSL supportée + révision déployée |

**Pipeline de journalisation.** Trois étages — le fast path ne formate
jamais rien :

1. **Noyau** : un événement `log` est un **enregistrement binaire à taille
   fixe** poussé dans le ring des événements : type (`log`/`inspect`),
   verdict, hook, `ifindex`, 5-tuple, `len`, timestamp monotone, `rule_id`.
   Pas de chaînes de caractères, pas d'IO — formater au noyau tuerait le
   fast path. Un événement `log` ne transporte pas de slice du paquet ;
   seuls les `inspect` remontent ≤ 256 o (3.6). Ring en mode écrasement,
   pertes comptées.
2. **Démon** : résolution de `rule_id` via les tables de la génération
   active → (ruleset, chaîne, **nom**, `loc`). La chaîne est son nom déclaré,
   ou le libellé `hook@iface` pour une chaîne anonyme (3.4) — c'est la valeur
   du champ `chain` des événements. C'est ici que le nom
   devient la **clé de corrélation des logs** — c'est sa raison d'être
   (3.6, « Noms et logs ») : le **ruleset d'origine** est rapporté avec lui
   (traçabilité, 3.4). Le `rule_id` désambiguïse les doublons de noms ; le
   démon enrichit (nom d'iface, verdict du cache, décision Luau).
3. **Sorties** : journal persistant via **journald** (à défaut syslog) —
   champs structurés, priorité selon le verdict (`drop` = warning,
   `inspect` = notice, `allow` = info), rotation = celle du système ;
   `lfwall monitor` en flux direct (JSONL + filtres) ; pertes du ring
   au-delà d'un seuil → avertissement + compteur dans `stats`.

**Opt-in par règle.** Seules les règles `with log` émettent ; tout le reste
est visible par les compteurs (`stats`). Un drop silencieux est voulu — un
scan à 10k pps ne doit pas remplir le disque. La réponse au « drop
inexpliqué » est la policy : `policy drop with log;` logge ce qui tombe en
policy (sans `with limit` : avertissement, 3.8). Les événements `inspect`
sont journalisés par nature — verdict et décision du slow-path.

```jsonl
{"ts_ns":1793123525000000000,"epoch":3,"rule_id":42,"rule":"no-telnet","chain":"ingress@eth0","iface":"eth0","ruleset":"prod","hook":"ingress","verdict":"drop","proto":"tcp","family":4,"src":"203.0.113.7","dst":"10.0.0.5","sport":51514,"dport":23,"len":52}
```

### 7.4 Conventions

- `--json` : sorties structurées **stable et versionnées**
  (`{"schema": 1, ...}`) — promesse de compat pour l'outillage.
- **Langue** : les diagnostics et toutes les sorties **lisibles par un
  humain** (résumés, `status`, `stats`, `monitor` en texte, messages
  d'erreur, suggestions) sont en **français**. Les **clés** de `--json` et
  `--jsonl` sont en **anglais stable** (`ok`, `diagnostics`, `severity`,
  `chain`, `rule_id`, `verdict`, `ring_drops`…) et ne changent pas ; les
  **valeurs** textuelles qui sont des messages (`message`, `suggestion`)
  restent en français — un outil doit s'appuyer sur `code` (`E…`/`W…`) et
  sur les clés, jamais sur le texte. Les identifiants techniques (noms de
  champs, codes, verbes de verdict, noms de hooks) restent en anglais dans
  les deux registres.
- Pas de couleur hors TTY ; `NO_COLOR` respecté.

## 8. Sécurité

### 8.1 Séparation des privilèges (D20)

Le démon est **découpé en deux processus** :

- **`lfwalld`** (privilégié) : charge et attache les programmes, possède les
  maps, lit le ring buffer, écrit le cache de verdicts et les sets
  dynamiques, sert la CLI. Démarré en root, il ne conserve que
  `CAP_BPF`, `CAP_NET_ADMIN` et `CAP_PERFMON` puis abandonne le reste ;
  il n'exécute **jamais** de code Luau.
- **`lfwall-inspect`** (workers) : utilisateur dédié `lfwall`, **aucune
  capability**, `no_new_privs` + filtre seccomp, aucun accès fichier ni
  réseau. Chaque worker exécute une VM Luau (bytecode/codegen chargés au
  démarrage, 3.6) et dialogue avec `lfwalld` par une **socketpair**.
- **Protocole** : messages binaires préfixés par leur longueur —
  `event` (fonction d'entrée, métadonnées, slice ≤ 256 o) → `verdict`
  (drop / allow / pas d'avis + raison) ; `set_op` (4.3) → acquittement.
  `lfwalld` valide tout message (taille, fonction connue, set dynamique
  existant) : un worker compromis ne peut que rendre des verdicts et
  modifier des sets dynamiques.
- **Budget (O36)** : le budget CPU Luau (50–100 ms) est vérifié par le callback
  `interrupt` de la VM aux **frontières d'interruption VM** (boucles, appels,
  points GC — pas à l'intérieur des fonctions C pures). En complément, `lfwalld`
  applique un délai d'horloge murale (`worker_timeout`, défaut 250 ms) sur la
  boucle epoll : un worker bloqué entre deux frontières d'interruption est tué
  proprement via `pidfd_send_signal` (par le spawner) et relancé, et la remontée
  prend la policy de la chaîne + alerte (3.6).
- **Hot-reload** : nouveaux workers lancés avec le nouveau script ; les
  anciens sont interrompus (3.6 « annulation à chaud »).
- **Binaire des workers** : `lfwalld --inspect-bin <chemin>`, **défaut**
  `/usr/local/libexec/lfwall/lfwall-inspect` (surchargeable par la variable
  d'environnement `LFWALL_INSPECT_BIN`). Le spawner est forké **avant**
  l'abandon des capacités — il conserve `SETUID`/`SETGID` pour passer les
  workers sous l'utilisateur dédié (`--user`). Chemin **vide** = slow path
  désactivé ; chemin **explicite introuvable** = échec fermé au démarrage
  (code 1) ; défaut introuvable = avertissement et slow path désactivé — les
  remontées `inspect` restent alors sans réponse et le paquet garde le
  verdict `on-miss` (défaut `drop`, 3.6).

### 8.2 CLI et fichiers

- La CLI parle à `lfwalld` par une socket Unix (`/run/lfwall.sock`,
  `0660`, groupe `lfwall-admin`) ; `check` reste exécutable sans démon ni
  privilège.
- Fichiers de règles et scripts : refusés s'ils sont modifiables par un
  autre utilisateur que root (fichier ou répertoire parent, includes
  compris) — erreur au chargement.
- État persistant (`/var/lib/lfwall`) : `0700`, propriété de root.

## 9. Décisions ouvertes & roadmap

| # | Question | Statut |
|---|---|---|
| D1 | `state` : table de flows BPF (option a, 6.2) | tranché v1 |
| D2 | `not` limité à un matcher simple | tranché v1, à réviser |
| D3 | Verdict `reject` (RST/ICMP) | tranché v1.0 (10.1) |
| D4 | Chaînes nommées : syntaxe en place ; `jump`/`goto` entre chaînes | v2 |
| D5 | Sous-ensembles de protocoles par hook (`icmpv6` sur egress ?) | à trancher |
| D6 | Sets depuis Luau : lecture de tout set, modification des seuls sets dynamiques (4.3) | tranché v1 |
| D7 | Héritage multiple : fusion enfant→parents gauche→droite ; `unrule` par nom | tranché v1 |
| D8 | Policy par hook (`drop` ingress / `allow` egress) rendue modifiable ? | ouvert |
| D9 | `on_inspect` : retour `continue` (reprendre l'évaluation à la règle suivante) | v2 |
| D10 | `conns` : compteur global ou par sous-réseau, en plus de par IP source | ouvert |
| D11 | Construction de règles par script (`fw.chain`) : retirée — macros/sets couvrent v1 ; inspection = seule API Luau | tranché |
| D12 | `routeset` en v1 : évalué avant les chaînes, marquage + redirection à l'acceptation, sans Luau | tranché |
| D13 | Re-résolution dynamique des MACs de gateway | v2 |
| D14 | Routage sur le hook egress | v2 |
| D15 | NAT : SNAT/masquerade en chaîne egress tranché v1.0 (10.2) ; DNAT = v2 | v1.0 partiel |
| D16 | Offload NIC : élargir l'éligibilité (sets dynamiques, compteurs matériels synchronisés, `state`, redirect des routes) | v2 |
| D17 | Attachement : seules les interfaces couvertes par une chaîne ; `lo` seulement si nommée (3.4) | tranché v1 |
| D18 | `ruleset enable/disable` : racines additionnelles, fusionnées comme des parents ajoutés en fin de liste (3.4) | tranché v1 |
| D19 | Générations par map-in-map, maps internes dimensionnées au contenu (5.1) | tranché v1 |
| D20 | Démon en deux processus : `lfwalld` privilégié / workers Luau sans privilège (8.1) | tranché v1 |
| D21 | Posture d'audit : épuisement par map (fail-open/fail-closed), matrice des acteurs de menace, invariant du ring buffer (9.1) | tranché v1.0 |

### 9.1 Posture d'audit (D21)

L'audit combiné sécurité/performance (arbre audité `a421cf1`,
CMake Debug, GCC 16.2.1 / clang 23.1.4) fait foi comme **preuve** ; cette
section fixe ce qui devient **normatif** : la posture d'épuisement par map,
la matrice des acteurs de menace, et l'invariant de conception du ring
buffer. Les identifiants `S*` (findings sécurité) et `P*` (findings perf)
sont ceux de l'audit ; leur clôture est suivie dans `ROADMAP-1.0.md` M5.1.
Les numéros de ligne cités sont ceux de l'arbre audité et peuvent avoir
dérivé depuis.

#### (i) Épuisement par map — fail-open / fail-closed

Table d'audit PART 3, traduite ; les identifiants techniques (noms de maps,
constantes, champs) sont conservés tels quels.

| Map | Dimensionnement | Déclencheur de remplissage (attaquant ?) | Comportement observé dans le code | Jugement visé | Verdict |
|---|---|---|---|---|---|
| `lfw_flows` (HASH, 262 144) | conntrack partagé | OUI — SYN/UDP usurpés correspondant à n'importe quelle règle `allow` | l'insertion `ct_accept` échoue silencieusement (`BPF_NOEXIST`, `bpf.c:423`) ; le paquet est re-classé `new` à chaque fois | fail-closed pour les règles dépendant de `state` (documenté, le nôtre) | OK ; ajouter un test « map pleine ⇒ pas de résurrection » + un compteur (inexistant aujourd'hui) |
| `lfw_conns` (HASH, 65 536) | GCRA TAT par (règle, src) | OUI — tout paquet NEW passant une entrée du matcher | l'insertion échoue ⇒ le matcher renvoie 0 ⇒ la règle « ne matche pas » ⇒ **fail-open** | doit être fail-closed (le verdict de la règle s'applique sous saturation) | Correctif (S2). HIGH |
| `lfw_verdicts` (LRU, 262 144) | cache de verdicts `inspect` | OUI — martèlement de flux sur n'importe quelle règle `inspect` | l'éviction peut retirer le verdict d'un flux actif en cours de TTL | documenté : LRU ⇒ ré-inspection, cohérent (l'invalidation par époque est aussi sûre) | OK ; ajouter un test (`test_inspect_lru_evict`) |
| `lfw_events` (RINGBUF, 4 Mo) | événements | OUI — règles `log`/`inspect` intensives | `reserve` échoue ⇒ drop compté dans `lfw_ring_drops` (`bpf.c:739-744`) ; le verdict noyau est déjà appliqué | fail-closed pour l'application, logs lossy — comportement nf canonique (« table full, dropping ») | OK ; documenter + surveiller |
| `lfw_dyn_cidrs` / `lfw_dyn_ports` (65 536) | D6/`fw.set` + chemins CLI | uniquement via le démon validé | l'update échoue ⇒ erreur « set plein » ; lookup manquant ⇒ « pas dans le set » | fail-closed si le set est utilisé dans un `drop` (…) via négation (ex. `not src @allow` préserve le fail-closed) ; fail-open si utilisé directement comme deny-set (test d'absence) | vérifier que le compilateur émet un comportement conscient de la négation ; ajouter le résumé à 3.4 (actuellement [NON DOCUMENTÉ]) |
| `lfw_cidrs` (LPM par génération) / `lfw_ports` / `lfw_entries` / `lfw_chains` / `lfw_routes` / `lfw_limits` | dimensionné au contenu à chaque reload, vérifié par `MapImage::overflows()` (`compiler/maps.cpp:285-300`) contre les maxima ABI ; le déploiement refuse les débordements | config admin au chargement uniquement | erreurs de déploiement avant tout swap | fail-closed (la config n'est jamais à moitié appliquée — modulo S4) | OK |
| `lfw_buckets` (ARRAY, `LFW_MAX_BUCKETS`) / `lfw_stats` (per-CPU HASH) | borné par la config | non | slot de seau absent ⇒ `take_token` renvoie 1 (illimité) seulement si la table de limites est malformée | fail-open une fois, impossible à la compilation | OK |

**État au HEAD `59e8e81`** (les verdicts ci-dessus sont ceux de l'audit, à
sa date) : S2 est **clos** — `conns_over()` renvoie « au-delà du seuil » sur
échec d'insertion, sans consommer de jeton (3.5.2, 6.2) ; S1 est **clos** —
clé du cache de verdicts = (5-tuple, ifindex, hook), ABI v8 (3.6, 5.2) ;
S3 est **clos** — `reject` sur trame VLAN = `drop` (10.1) ; S13 est **clos**
— `len` borné à la taille L3 réelle (3.5.2) ; S11 est **tranché** — défaut
« à la nftables » documenté (6.2). Le test « map pleine ⇒ pas de résurrection »
de `lfw_flows` existe désormais (`test_s2_flows_full_new_connection_fails_closed`) ;
restent à ajouter le **compteur** de `lfw_flows` plein et le test d'éviction LRU
de `lfw_verdicts` (`test_inspect_lru_evict`, proposé par l'audit, absent). Les
autres findings (S4–S10) ne portent pas sur l'épuisement d'une map : leur
clôture est tracée dans `ROADMAP-1.0.md` M5.1.

#### (ii) Matrice des acteurs de menace

Ce que le pare-feu **défend** : filtrage du trafic IPv4/v6 unicast en
ingress (XDP drv/skb sur toutes les interfaces couvertes hors `lo`), egress
via TCX/classic-egress, application du routage en noyau depuis le routeset
(`bpf_fib_lookup` + réécriture L2), état `new`/`established`/`related`/
`invalid`, rate-limits GCRA `limit` et `conns`, sets dynamiques, slow path
`inspect` avec cache de verdicts par flux, et reload atomique complet
(époque + double tampon de génération avec rollback). Ce qu'il **suppose** :
noyau ≥ 6.6 (TCX) et verifier correct (à ne pas lire comme garanti), `/sys/fs/bpf` privé de
root (aucune application de permissions de map dans le code [NON VÉRIFIÉ :
on s'en remet à umask/bpffs]), l'admin propriétaire de `/etc/lfwall/*.fw` et
les membres du groupe de `/run/lfwall.sock` sont des principaux de confiance,
et les sysctls `kernel.unprivileged_bpf_disabled=2`, `randomize_va_space=2` et
un JIT durci compilé — dont aucun n'est vérifié avant S10.

Table d'audit PART 2, traduite.

| Acteur | Capabilities | Capacités réalistes contre lfwall aujourd'hui | Mitigations résiduelles à ajouter |
|---|---|---|---|
| (a) distant non authentifié | aucune | Tout ce qui est joignable par paquet dans `lfwall.bpf.c`. Malformé ⇒ `parse()` échoue ⇒ `XDP_DROP` (fail-closed, les deux hooks ; ARP passe par conception). Findings S1 (confusion de cache inter-interfaces), S2 (`conns` fail-open), S3 (RST sur trame taguée), S13 (mensonge sur `len`), S11 (politique fragments), plus DoS par remplissage de maps (`lfw_flows` 262 k entrées ⇒ DoS des nouvelles connexions pour les configs dépendant de l'état ; inondation du ring buffer ⇒ famine du monitor, bornée et comptée dans `lfw_ring_drops`). | Correctifs S1–S3 ; plafond de flux NEW par source dans le noyau (un compteur d'ombre de `lfw_flows` par (chaîne, src) — coûte un second lookup de hash sur les seuls nouveaux flux, ~2–4 % de p99, estimation [NON MESURÉ]) ; GCRA de débit de log partout. |
| (b) local non privilégié | aucune | La CLI `lfwall` est un client mince ; socket du démon `0600` (bind `-umask 0177`, `lfwalld.cpp:~140-165`) ⇒ aucune opération sans groupe/root. `check` peut parser n'importe quel fichier lisible avec les portes de confiance désactivées (par conception, non-root : `service.cpp:compile_request` ne filtre que sur `geteuid()==0`). Attaques : fuzzer le parseur (traversée d'`include` bornée par `trusted_files_only` en root ; `max_include_depth`, imbrication 64, macros 8, DNF 64, sets 65 536, règles/chaîne 4096 — tous appliqués avant compilation, `resolver.hpp:23-25`, `parser.hpp:16-19`), spammer la socket de contrôle (`SO_TIMEOUT` 5 s, thread d'accept unique en flux unique — sérialise les requêtes avec `dispatch_mu` : un client lent retarde les autres clients de contrôle, DoS modeste). Aucun chemin de privesc trouvé : pas d'`exec`, pas de shell, pas de surface de format-string (tout en `std::print`/`std::format` avec `"{}"`), pas de NaN dans les chemins de parse numérique (`parse_uint` seulement). | Allowlist `SO_PEERCRED` en plus des permissions FS ; budget de débit/taille par client ; sortir les opérations privilégiées du thread d'accept (http de M5). |
| (c) local `CAP_BPF` | BPF (+ `NET_ADMIN`/`PERFMON`) | Peut remplacer/renommer les maps épinglées, découpler le slot de génération, empoisonner `lfw_verdicts` (écrire un `allow` empoisonné pour N'IMPORTE QUELLE 5-tuple : LRU 262 144 entrées, clé forgeable [S1 la rendait en plus inter-interfaces]), détacher ou remplacer le prog XDP sur n'importe quelle interface (`CAP_NET_ADMIN`), remplir les maps (DoS BPF du pare-feu). C'est la menace Cilium/BPFDoor : le pare-feu offre lui-même à un attaquant `CAP_BPF` une primitive d'injection de politique toute faite, parce que les verdicts et les règles vivent dans des maps visibles du monde et indexées par des 5-tuples devinables. | Inventaire d'intégrité (`owned_prog_ids` existe mais seulement de notre côté ; ajouter la détection d'altération : digest périodique du dump `bpftool` de `lfw_active`, `lfw_epoch`, tailles `lfw_chains` + échantillon d'une page d'entrées, alerter au changement) ; épingler les fds de map une fois et les tenir hors des répertoires lisibles du monde (`pin_dir_mode` 0700 est le défaut de `create_directories` — [NON VÉRIFIÉ] ; forcer 0700 et `chown root` au démarrage) ; alerter sur les chargements `bpf()` par d'autres via auditd. |
| (d) co-résident (canal auxiliaire) | aucune | Angle Spectre-v1 : le programme XDP tourne borné par le verifier sur des cœurs partagés ; l'attaquant via BPF non privilégié (si `unprivileged_bpf_disabled=0`) peut courir l'amorçage de cache contre les lookups de maps du pare-feu (timing de la région des règles). Le contenu des règles est un secret de faible valeur (il fuit quels ports/CIDR sont autorisés, pas des clés). Aucune clé de session ni autre secret dans d'autres maps n'existe dans ce code [VÉRIFIÉ : aucune map porteuse de secret dans `abi.h`]. Avec `unprivileged_bpf_disabled=2` la primitive disparaît ; le durcissement JIT (`bpf_jit_harden=2`) bloque le constant blinding/TI. La classe CVE-2026-64508 (JIT BRPR) exige un noyau corrigé [NON VÉRIFIÉ : documenter le noyau minimal dans les notes de version, cf. 3.4]. | Vérification au démarrage (S10) ; garder `lfw_verdicts` en LRU non préalloué (c'est un LRU, tailles dynamiques — bien) ; côté ordonnanceur : recommander `isolcpus` pour les cœurs TX ; ne pas colocaliser `lfwalld` avec des locataires non fiables. |

#### (iii) Invariant de conception — le ring buffer reste unique et partagé

`lfw_events` est **un** `RINGBUF` de 4 Mo, consommé par **un seul** fan-out
du slow path (M4.1). **Un ring par CPU serait le mauvais choix si `inspect`
devenait un jour implicitement per-CPU** — c'est un invariant, pas une
préférence :

- la comptabilité des pertes (`lfw_ring_drops`) deviendrait par CPU et non
  sommable de façon stable : `stats` mentirait sur la perte réelle, alors que
  la perte de logs est précisément ce que 3.6 (point 6, « anti-abus ») et 7.3
  promettent de compter ;
- l'ordre par flux serait perdu (deux paquets du même flux sur deux CPU dans
  deux rings) : le slow path pourrait décider deux fois le même flux et
  écrire des verdicts concurrents non ordonnés dans `lfw_verdicts` ;
- la mémoire serait multipliée par le nombre de CPU (4 Mo × N) pour un gain
  nul tant que le consommateur est unique ;
- le contrat « un consommateur noyau unique » et le fan-out vers `monitor`
  seraient à réécrire.

Si `inspect` devient per-CPU implicite (cache de verdicts par CPU, affinité
worker par CPU, ou évaluation `inspect` dans le fast path par CPU), c'est une
**décision explicite** à trancher en section 9 — pas un effet de bord d'une
optimisation. Elle devra alors fournir : (a) un compteur de pertes par CPU
sommé dans `stats`, (b) une garantie d'ordre par flux, (c) un consommateur
unique conservé.

## 10. Extensions v1.0 (décisions verrouillées 2026-11-10)

Toutes ces extensions s'appuient sur la machinerie existante (entrées d'ABI,
verdicts, sets dynamiques, générations) ; les évolutions d'ABI v1.0 vont de
**v7** (VLAN) à **v8** (S1 : clé du cache de verdicts scopée par site
d'attachement, cf. 3.6 et 5.2), **v9** (M9 : NAT IPv4), **v10** (M7.1/M7.2 :
timeouts conntrack), jusqu'à **v11** (M7.5 : canary deploy `lfw_active_if`).

### 10.1 Verdict `reject` (tranche D3)

`reject` est un quatrième verdict : le pare-feu répond activement à la source
au lieu du drop silencieux — **RST forgé** pour TCP (seq/ack calculés depuis le
paquet entrant), **ICMP port-unreachable** (type 3 code 3) pour UDP, ICMP
dest-unreachable sinon.

```
rule "telnet" reject tcp dport 23;
rule "no-udp" reject udp;                          -- ICMP port-unreachable
rule "rst-only" reject tcp with tcp-reset;         -- force le type d'erreur
rule "adm" reject with icmp-admin-prohibited;
```

Compté dans `stats`, émis dans `monitor` avec `verdict:"reject"` ; Luau peut
renvoyer `reject` (même enum). Comportement identique sur les deux hooks.

Sur une trame **taguée** (802.1Q/QinQ), `reject` se dégrade en **`drop`** :
la réponse forgée exigerait de peler les tags (`bpf_xdp_adjust_head` à delta
variable, que le verifier refuse) et les offsets de l'en-tête cité seraient
lus sur les octets du tag — jamais de réponse forgée depuis des champs
décalés, jamais de RST/ICMP émis vers une IP:port dérivée de l'attaquant
(S3, audit D21).

### 10.2 NAT IPv4 — clause de chaîne egress (tranche D15, SNAT seulement)

```
egress on "wan" {
    policy drop;
    masquerade;                    -- SNAT vers l'IP courante de "wan" (relue au déploiement)
    snat to 203.0.113.5;            -- ou IP fixe (les deux exclusifs : erreur si présents tous deux)
    rule "out" allow to 0.0.0.0/0;
}
```

Bâti sur le forwarding (3.11) + la table de flows : l'entrée conntrack porte le
mapping NAT, les réponses sont dé-NATées. `masquerade` lit l'adresse de
l'interface au déploiement (netlink, comme les MACs de gateway).

### 10.3 Sets de domaines (3ᵉ kind d'élément) et allowlist DNS

```
set allow_domains dynamic;
set add allow_domains domain "cdn.example.com" --timeout 5m
rule "cdn" allow from allow_domains tcp dport 443;
rule "inline" allow from domain "api.example.com";   -- sucre : set anonyme dynamique
```

`domain "x"` est un élément de set : le démon résout le domaine (A/AAAA) et
écrit les CIDR résultants dans le set dynamique avec expiration = TTL DNS
(refresh à TTL/2 ; domaine qui ne résout plus → set vide → fail-closed).
Écriture identique depuis Luau : `fw.set("allow_domains", "add", "domain:example.org")`.
Les sets dynamiques sont **persistés au restart** (fichier d'état, rechargés au
boot, re-résolus si expirés).

### 10.4 Timeouts conntrack — deux niveaux (D1 complété)

- **Simple, par règle** : `rule "web" allow tcp dport 443 with timeout 300s;` —
  le flow créé par la règle porte ce timeout (champ `lfw_flow.timeout_s`).
- **Fin, global** : bloc racine
  ```
  ct timeouts { default 120s; tcp new 30s; tcp established 300s; tcp closing 60s; udp 60s; icmp 30s; }
  ```
  compilé en map `lfw_ct_timeouts[proto × état]`. La règle gagne sur le global.
  Sans déclaration : constantes actuelles (rétrocompatible). Visible dans
  `lfwall flows` (TTL restant).

### 10.5 Canary deploy

```
lfwall load rules.fw --only eth0     -- nouvelle génération attachée UNIQUEMENT sur eth0
lfwall monitor --jsonl               -- observer
lfwall stats
lfwall promote                       -- bascule lfw_active sur la nouvelle génération partout
lfwall abort                         -- jette la génération canary
```

Mécanisme : map `lfw_active_if[ifindex] → génération` (**ABI v11**), consultée par le
programme XDP avant `lfw_active`. `promote` = bascule de `lfw_active` + vidage de
`lfw_active_if` ; `abort` = retour au slot précédent. Les événements portent
(ifindex, génération) donc `monitor` distingue canary et production.

### 10.6 Observabilité v1.0 (M4, via spdlog)

- `monitor [--chain C] [--rule R] [--max N] [--jsonl]` — stream JSONL des
  événements de log (fait, M4.1).
- `stats [--json|--prom]` — compteurs `lfw_stats` (somme per-CPU) +
  `lfw_ring_drops`, ids résolus via l'IR actif (fait, M4.1) ; `--prom` = exposition
  texte Prometheus.
- `lfwall flows` — dump de la table conntrack (`lfw_flows`) avec TTL restant.
- **Exporteurs dans lfwalld (spdlog, lié à lfwalld seul — jamais au worker
  seccomp'd)** : syslog **RFC 5424** (custom sink UDP/Unix, best-effort, pertes
  comptées) + **sink fichier JSONL**. spdlog 1.17 paquet système,
  `find_package(spdlog CONFIG)`.
- `fw.log("info", "message", {champ=valeur, …})` dans le script Luau → message
  `LOG` worker→démon → exporteurs, champs structurés. Niveaux mappés sur les
  sévérités RFC 5424.
- `with log rate N/s` — modificateur : GCRA (même mécanique que `limit`)
  appliqué aux **événements de log** d'une règle/policy.

### 10.7 Matchers on-wire v1.0 (ABI v7)

- **VLAN** : `vlan 10`, `vlan 10..20`, `vlan {10, 20}` / `vlan vids`,
  `cvlan …` (C-tag QinQ), `vlan none` (non taggé). Champs `LFW_F_VLAN`/
  `LFW_F_CVLAN` + id dans `pkt`/`lfw_entry`.
- **TLS/HTTP metadata** (sans déchiffrement) : `tls sni "cdn.example.com"`,
  `http host "api.example.com"`. Parse du ClientHello / header Host en XDP,
  comparaison bornée.

### 10.8 Inspection de flux déchiffrés — `inspect X via Y`

Grammaire : `rule "nom" inspect [X] [via Y] <matchers> with <mods>;`

- **X** (sujet, objet remis à la fonction Luau nommée d'après la règle) :
  `pkt` (**défaut implicite** — les règles existantes inchangées) ou `stream`.
- **Y** (point d'accroche, obligatoire si X=`stream`) : `ssl_read`, `ssl_write`
  (uprobes bibliothèques TLS), `ktls` (offload noyau).
- Combinaisons invalides (`via` sans `stream`, X inconnu, Y inconnu) = **erreur
  de sémantique** (jamais de no-op silencieux).

Contrat Luau pour X=`stream` : `function nom(s: Stream): boolean` avec
`Stream{ data: buffer, dir: "read"|"write", pid: number, comm: string, fd: number }`.
Verdict, cache LRU, `with limit`, `with ttl`, `on-miss`, époque, `monitor` :
identiques à `inspect` paquet. Pour `stream`, seuls les matchers processus
(`pid`, `comm`) ont un sens. v1.0 livre le **câblage + contrat + tests à flux
injecté** ; les attacheurs uprobe/kTLS effectifs sont v1.1.
