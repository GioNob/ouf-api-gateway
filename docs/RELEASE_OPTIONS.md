# Opzioni del pacchetto pubblicato

`release-options.json` elenca le funzioni accese nel pacchetto che la CI pubblica. È l'unica fonte: le variabili
`OUF_GATEWAY_INCLUDE_*`, `OUF_GATEWAY_COLUMN_MEANING`, `OUF_GATEWAY_CSV_*`, `OUF_GATEWAY_REFERENCES`,
`OUF_GATEWAY_VERIFIED_MEANING_TERMS` e `OUF_GATEWAY_OPEN_DATA_*` delle impostazioni di GitHub, citate in altri
documenti di questa cartella, non hanno più effetto sulla pubblicazione.

- Ogni voce è un'opzione di `python3 -m tools.gateway_release_bundle`. Un'opzione sconosciuta, ripetuta o riservata
  all'esecuzione (`--output`, `--workflow-path`, `--run-id`) ferma la CI.
- Per accendere o spegnere una funzione si modifica il file con una proposta di modifica. La scelta resta nella storia,
  insieme al codice che seleziona.
- `gateway-release-options.json`, pubblicato con il pacchetto, riporta le opzioni usate. L'installatore le confronta con
  quelle che si aspetta.

## Ricerca CSV nei cataloghi esterni

Il pacchetto pubblicato accende `--csv-external-discovery-v2` dal 31/12/2026, dopo la verifica dei contratti fra i moduli.
L'opzione richiede `--include-row-model-v2` e `--verified-meaning-terms`.
Seleziona insieme la verifica iniziale V2, la rilettura dell'autorità
`row-model-meaning-current`, la prova `row-model-discovery-proof`, l'adozione
`semantic-human-proposal-adopt` e la variante `discoveryUpdate` di proposta e
riconciliazione. Il listener dei mandati richiede in parallelo
`csvExternalDiscoveryV2Enabled: true`, i due flag Row Model e il normale
`meaningVerification` con endpoint, file del token e chiave indipendente.

Per la prova usare su Semantic lo scope già previsto per `csv-evidence`.
Su Onboarding usare lo scope di lettura Row Model per la prova di Semantic.
Verificare [ricevute, limiti e contratti](CSV_EXTERNAL_DISCOVERY_V2.md)
con i tre moduli a ogni cambio del contratto.
Disattivandolo, verificare la rimozione delle rotte dall'installazione.
Il generatore le esclude dal pacchetto e non modifica un'istanza già avviata.
