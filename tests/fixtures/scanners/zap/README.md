# ZAP fixture

`traditional.json` has hand-built values. Its key set at the top, site, alert and instance levels matches a live ZAP 2.16.1 report against Juice Shop (`Z2-fixture-keys` in `tmp/run-6-1-zap.sh`).

Fields follow the template and the sample report:

- https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/
- https://www.zaproxy.org/docs/desktop/addons/report-generation/templates/ (template id `traditional-json`)
- `report.json` in the reports add-on (`site`, `alerts`, `instances`, and the field names used here)
