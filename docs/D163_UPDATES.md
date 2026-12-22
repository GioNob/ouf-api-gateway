# D-163 D · Confine Gateway

## Attivazione

Il catalogo ordinario esclude le dichiarazioni `INACTIVE`. Per produrre il profilo di
qualificazione usare `python -m tools.materialize_updates` con `--projection`,
`--output`, `--oidc-ref`, `--delegation-env` e `--owner-env`. Gli ultimi tre sono
un riferimento APISIX e due nomi distinti di variabili. L'output comprende
l'ingresso MCP, la rotta execute di base e il login condiviso. Va integrato
nel bundle governato evitando di duplicare quelle rotte. Nessuna pubblicazione
è eseguita dal materializzatore.

Servono entrambi i booleani `gateway.UPDATE_ROUTES_ENABLED` e
`gateway.UPDATE_ADMIN_GRANTS_ENABLED` nella proiezione privata. Mancanti o
diversi da true escludono tutte le rotte D-163. Configurare anche

* `iam.updates.tenantId` e `iam.updates.thsClient` per l'identità HUMAN
* `iam.updateRoles` con le chiavi letterali `ouf.updates.read` e
  `ouf.updates.confirm`, oppure i valori proiettati
  `iam.ouf.updates.read.externalRole` e `iam.ouf.updates.confirm.externalRole`
* facoltativamente `iam.workloadClients.updateProducer` e
  `iam.workloadClients.updateRelease`. Ogni client abilita solo le proprie
  rotte interne. Client condivisi con MCP o con l'altro servizio sono rifiutati.

## Autorità

Il Gateway filtra gli scope di aggiornamento nella prova firmata e negli
header MCP. La sola lettura richiede HUMAN, issuer, audience, tenant e ruolo
esterno verificati. La ricevuta Onboarding lega corpo, percorso, scadenza,
scope e chiave. Il registro attivo dei grant viene ricontrollato dall'owner
anche su pagina successiva e al consumo. Il Gateway non può accertare una
revoca IAM successiva all'emissione di un token senza evidenza aggiornata.

La pagina `/trusted-human/updates/` usa il login THS esistente. Il proxy
elimina bearer e header OUF del chiamante. Il POST è limitato a
`/trusted-human/updates/api/{uuid}`. Sessione, CSRF, permessi di lettura e
conferma e registrazione atomica della decisione sono verificati da Onboarding.
Il modello Python di autorizzazione preliminare non sostituisce quel controllo.
Nessuna decisione viene accettata da una capability MCP.

Il client produttore usa `ouf.updates.publish` per `notices`. Il client di
rilascio usa `ouf.updates.release` per tutte le operazioni `release/*`.
Con `release/unobserved` Deploy dichiara che nessun run corrisponde al
dispatch prenotato; Onboarding decide se attendere, riprovare o fermarsi. Le rotte tecniche sotto `/api/internal/v1/onboarding/updates/` sono

* `POST notices`
* `GET release/outbox`
* `POST release/reserve`
* `POST release/unobserved`
* `POST release/run`
* `POST release/authorize`
* `POST release/consume`
* `POST release/receipt`

Il proxy non ritenta le mutazioni. Onboarding e Deploy riconciliano gli esiti
ambigui e garantiscono il consumo monouso. Le approvazioni GitHub restano
necessarie in fase 1. Contratto e verifica del mandato unico competono a
Onboarding e all'esecutore Deploy.

## Proiezione degli incidenti

Configurare `UPDATE_INCIDENT_COLLECTOR_ENABLED=true` sul collector e
sull'owner Java. Pianificare `python -m tools.gateway_operational_collector updates`
con `--store`, `--status`, `--uid`, `--gid`, `--tenant`, `--installation` e
`--max-age` in secondi. Il periodo di osservazione deve essere inferiore alla
soglia di freschezza del riepilogo. La pianificazione legge lo stato corrente
anche tra due scansioni. Nessun ciclo di retry o invio di notifiche nel probe.

Il produttore fidato pubblica atomicamente su POSIX un file regolare privato
0600, massimo 2 MiB, con proprietario e gruppo configurati e directory protette.
Schema chiuso locale distinto da `ouf.update-notice.v1`

| Campo | Valore |
|---|---|
| schema | `ouf.update-incident-status.v1` |
| generation | Intero positivo crescente, stesso contenuto a parità di generazione |
| tenantId, installationRef | Ambito esatto, un solo ambito per archivio SQLite |
| checkedAt | Secondi Unix della verifica di copertura |
| complete | true |
| items | Fino a 5000 righe, chiavi univoche |

Ogni riga contiene esclusivamente `dedupKey`, `severity`, `firstSeenAt`
(secondi Unix) e `treatmentVerified` (booleano). Il produttore conserva le
righe aperte e ripresenta le chiusure fino all'acquisizione. Solo un trattamento
verificato consente OPEN → RESOLVED. Un'assenza, una scansione parziale o un
ritorno al predecessore non provano il trattamento. HIGH apre ERROR e passa a
CRITICAL dopo sette giorni. CRITICAL è urgente da subito e scaduto dopo 24 ore.
MEDIUM e LOW non aprono incidenti. Il Gateway conserva la chiave derivata
dall'ambito e dall'identificatore di deduplica, senza collegamenti THS.

Il checkpoint e le transizioni sono nella stessa transazione SQLite.
Un'interruzione prima del commit lascia valida l'ultima generazione acquisita.
Un input non valido apre un solo incidente di copertura. Una nuova osservazione
valida lo risolve. La mancata esecuzione del collector rende il riepilogo parziale
alla scadenza delle evidenze.

## Qualificazione ancora necessaria

* Deploy deve collegare la consegna `/incidents` alla proiezione protetta,
  garantire la conferma persistente della consegna e fornire le prove di
  trattamento. Non inviare il documento amministrativo integrale al collector.
* Verificare insieme le identità del profilo privato, il bundle APISIX,
  il login THS, la revoca durante la revisione e le ricevute. Le dichiarazioni
  MCP sono congelate in `contracts/mcp-capabilities-updates.json`.
* Eseguire i test Java degli owner e la prova integrata di consumo concorrente,
  recupero del rilascio e ripristino del servizio. Rischi e conservazione
  delle evidenze a 24 mesi restano responsabilità dei rispettivi gestori.
