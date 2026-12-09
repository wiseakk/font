# Veyon Research Lab

Стенд состоит из двух собственных Linux-ВМ. Master запускает официальный Veyon Master. На Client служба Veyon запускает Veyon Server в тестовой графической сессии. Сервер проверяет аутентификацию и применяет локальный режим доступа. Внутренний VNC работает на loopback, а Worker выполняет отдельные функции. [Компоненты и сетевые порты](https://docs.veyon.io/en/latest/admin/introduction.html#components)

## Подготовить ВМ

1. Установите одинаковую поддерживаемую версию Veyon на обе ВМ. Сначала установите пакеты и снимите базовые снапшоты ВМ. Затем выключите адаптеры NAT и мостов и подключите обе машины к одной внутренней сети гипервизора без uplink. Например, назначьте Master `192.168.77.10/24`, Client `192.168.77.20/24`. Шлюза и DNS стенду не требуется.
2. Создайте отдельные лабораторные учётные записи. Для проверки входа и правил заведите пользователя с разрешённым доступом и пользователя с валидной лабораторной учётной записью, которому правила откажут. Настройте режим входа в Veyon Configurator и проверьте, что правила установлены на Client. [Настройка аутентификации](https://docs.veyon.io/en/latest/admin/configuration.html#authentication), [правила доступа](https://docs.veyon.io/en/latest/admin/access-control-rules.html)
3. Для отдельной проверки аутентификации по ключам создайте пару в Veyon Configurator внутри Master. Распространите только открытый ключ на Client. Назначьте закрытому ключу лабораторную группу Master. Переключите обе машины на тот же метод и повторите разрешённый вход. Настройки и ключи остаются в лаборатории. [Управление ключами](https://docs.veyon.io/en/latest/admin/configuration.html#key-management)
4. Во встроенном каталоге Master добавьте только Client по числовому адресу. Запустите Veyon Service штатным способом и откройте тестовую графическую сессию на Client. Используйте обычную демонстрацию или тестовое сообщение. Содержимое сессии в GHOST не записывается.

## Controller на Master

Создайте локальный файл `lab.json` с правами `0600`. Укажите имя реального интерфейса своей ВМ.

```json
{"enabled":true,"interface":"enp0s3","subnet":"192.168.77.0/24","devices":{"client":{"address":"192.168.77.20","port":11100}}}
```

Команды запускаются с консоли внутри изолированной Master-ВМ. Controller проверяет, что включён один лабораторный интерфейс, нет шлюза и что адрес Client находится на прямом маршруте по этому интерфейсу. `open-master` дополнительно сверяет адреса встроенного каталога со списком. Определение типа виртуального коммутатора остаётся задачей настройки гипервизора.

```bash
python3 linux/veyon_controller.py --config lab.json service
python3 linux/veyon_controller.py --config lab.json status client
python3 linux/veyon_controller.py --config lab.json features
python3 linux/veyon_controller.py --config lab.json open-master
python3 linux/veyon_controller.py --config lab.json view client
python3 linux/veyon_controller.py --config lab.json message client
```

`status` проверяет доступность TCP-привязки. Результат аутентификации и допуска наблюдайте в официальном Veyon. `view` открывает официальный просмотр для указанного Client. `message` отправляет фиксированное лабораторное сообщение. [Официальный Veyon CLI](https://docs.veyon.io/en/latest/admin/cli.html)

## Записать результаты

Отдельно проверьте состояние службы, разрешённый вход, отказ по правилам для второй учётной записи и отображение тестового сообщения. Создайте `veyon-results.json` только после испытаний. Укажите фактические `true` или `false` в `passed` для проверок `service`, `authentication`, `access` и `message`. Время `observed_at` должно содержать часовой пояс. Форма файла приведена на примере проверки службы.

```json
{"category":"veyon","observed_at":"2026-01-15T10:00:00Z","rows":[
  {"type":"lab","check":"service","passed":true}
]}
```

```bash
python3 collector.pyz snapshot --redact --authorized --policy-report veyon-results.json -o lab.ghost
python3 linux/analyst.py --offline --no-ollama --archive lab.ghost
```

В Veyon Intelligence откройте локальные наблюдения и приложенные результаты. Результат из JSON помечен как предоставленный оператором. Схема архитектуры и рекомендации используют официальную документацию.
