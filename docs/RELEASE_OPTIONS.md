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

La 1290 lascia `release-options.json` invariato. Il profilo di prova
`--csv-external-discovery-v2` richiede `--include-row-model-v2` e
`--verified-meaning-terms`. Il listener dei mandati richiede in parallelo
`csvExternalDiscoveryV2Enabled: true`, i due flag Row Model e il normale
`meaningVerification` con endpoint, file del token e chiave indipendente.
Prima del rilascio verificare [compatibilità e limiti della 1290](CSV_EXTERNAL_DISCOVERY_V2.md).
