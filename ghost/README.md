# GHOST 6.1 · Collector MAX

**Collector** собирает локальные наблюдения Linux и сохраняет переносимый архив `.ghost`. Для него достаточно Python 3.10+ и одного файла [collector.pyz](collector.pyz).

```bash
python3 collector.pyz snapshot --max --redact --preview
python3 collector.pyz snapshot --max --redact -o capture.ghost
python3 collector.pyz inspect capture.ghost
```

**Intelligence** открывает архив, строит отчёт и карту по сохранённым данным. На аналитической станции можно использовать уже установленную локальную модель Ollama.

```bash
python3 linux/analyst.py --offline --archive /путь/к/capture.ghost
```

Откройте `http://127.0.0.1:8765/`. Выберите исследование и снимок, затем изучите карту, исходные записи или скачайте отчёт HTML/Markdown.

**Portable** остаётся самостоятельной прошивкой ESP8266 с Messenger, Wi-Fi Radar и компактной сводкой. Для перехода на 6.0 её перепрошивать не нужно.

[Запуск, формат архива, проверка и прошивка ESP](docs/README.md)

[Режим MAX, структура архива и сравнение сборок](docs/collector-max.md)

[Изолированная лаборатория Veyon и штатный Controller](docs/veyon-lab.md)
