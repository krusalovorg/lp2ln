# Монитор испытаний Opus

Окно мониторинга обновляется раз в секунду и работает как с растущими, так и с
завершёнными журналами JSONL от RTC-пробы. Требуется Python 3 со стандартной
библиотекой. На ПК из корня рабочей копии запустите команду для нужной топологии.

```powershell
# Три процесса на одном хосте, локальная репетиция
python tools/opus_monitor.py --topology local --pc .\a.jsonl --riga .\b.jsonl

# Два реальных endpoints и парижский ретранслятор
python tools/opus_monitor.py --topology wan --pc .\pc.jsonl --riga .\riga.jsonl
```

Откройте [монитор на ПК](http://127.0.0.1:17883/). Параметр `--port` меняет
порт HTTP. Укажите хотя бы один журнал. Второй файл может появиться позже.
Для просмотра живого WAN-прогона обновляйте на ПК локальную копию журнала Риги.
Выбор `local` или `wan` задаёт подписи топологии. Для сверки двух сторон
монитор проверяет общий идентификатор сеанса и разные роли.

Кнопки направления меняют передатчик и получатель. График показывает изменения
счётчиков между соседними замерами по локальным монотонным часам каждой стороны.
Пакеты/с — частота принятых к отправке либо уникальных принятых пакетов. кбит/с —
битрейт полезной нагрузки Opus, без заголовков RTC, защиты и транспорта. Прочерк
означает отсутствие замера. Последний интервал завершённого прогона может
включать время ожидания последних пакетов.

Текущие пропуски номеров могут уменьшиться при переупорядочивании. Итоговая
потеря доставки равна числу пакетов, принятых к отправке, за вычетом уникальных
пакетов, полученных после опустошения очередей. Для этого нужны финальная
квитанция отправителя или совпадающие успешные итоги обеих сторон. Ноль PLC
означает, что декодеру не пришлось синтезировать кадры для маскировки потерь.
Проверка аудиофайла учитывает реально декодированные активные PCM-отсчёты.

HTTP-сервер слушает только `127.0.0.1`. В браузер передаются выбранные
счётчики, виды аудиоисточников и ограниченная история. Сервер читает только
пути JSONL, переданные в командной строке. Остановить монитор можно нажатием
Ctrl+C.

## Локальная репетиция с аудиофайлом

В корне рабочей копии на Windows соберите пробу. Для C-составляющей Opus
потребуются инструменты сборки, указанные ниже. `ffmpeg` должен быть доступен
через `PATH`. Выберите файл длиной как минимум десять секунд. Длительность
испытания задаётся целым числом от 1 до 220 секунд.

```powershell
cargo build --locked --release -p lp2ln-rtc --bin lp2ln-rtc-probe
$Audio = Read-Host "Полный путь к локальному аудиофайлу"
python tools/rtc_local_trial.py --binary .\target\release\lp2ln-rtc-probe.exe --audio "$Audio" --seconds 10 --output .\rtc-local-trial
```

Для наблюдения откройте второй терминал в корне рабочей копии.

```powershell
python tools/opus_monitor.py --topology local --pc .\rtc-local-trial\a.jsonl --riga .\rtc-local-trial\b.jsonl
```

Runner сам запускает три процесса и готовит одноразовые независимые ключи.
Узел A отправляет содержимое файла, узел B — свой контрольный тон. Runner
помещает временный PCM и ключи в закрытый каталог на время выполнения.
После завершения остаются три отчёта JSON, два журнала телеметрии и логи
процессов. Для следующего прогона укажите новый каталог вывода.

## WAN с тремя отдельными процессами

Здесь A работает на ПК Windows, ретранслятор — в Париже, B — в Риге.
Используйте одинаковый исходный код на всех трёх хостах. На Windows нужны
Rust с MSVC и CMake, на Linux — Rust, CMake, C-компилятор и средства сборки.
Команды предполагают два настроенных SSH-псевдонима `lp2ln-paris` и
`lp2ln-riga` с проверенными ключами хостов. Используйте отдельный свободный
порт UDP 45883 на Париже с доступом от ПК и Риги. Обоим конечным узлам
понадобится числовой адрес Парижа в формате `IP:45883` либо `[IPv6]:45883`.
Укажите фактические адреса только при локальном запуске.

### Подготовка и обмен открытыми идентификаторами

На каждом Linux VDS из корня его рабочей копии выполните:

```sh
set -eu
cargo build --locked --release -p lp2ln-rtc --bin lp2ln-rtc-probe
umask 077
mkdir "$HOME/lp2ln-opus-trial"
cp target/release/lp2ln-rtc-probe "$HOME/lp2ln-opus-trial/probe"
cd "$HOME/lp2ln-opus-trial"
```

В Париже выполните `./probe init relay paris`. В Риге выполните
`./probe init b riga`. На ПК в корне проекта выполните:

```powershell
cargo build --locked --release -p lp2ln-rtc --bin lp2ln-rtc-probe
$Lab = (New-Item -ItemType Directory .\rtc-wan-trial -ErrorAction Stop).FullName
& .\target\release\lp2ln-rtc-probe.exe init a "$Lab\pc"

scp "$Lab\pc\hop.pub" lp2ln-paris:lp2ln-opus-trial/pc-hop.pub
scp "$Lab\pc\endpoint.pub" lp2ln-riga:lp2ln-opus-trial/pc-endpoint.pub
scp lp2ln-paris:lp2ln-opus-trial/paris/hop.pub "$Lab\paris-hop.pub"
scp "$Lab\paris-hop.pub" lp2ln-riga:lp2ln-opus-trial/paris-hop.pub
scp lp2ln-riga:lp2ln-opus-trial/riga/hop.pub "$Lab\riga-hop.pub"
scp "$Lab\riga-hop.pub" lp2ln-paris:lp2ln-opus-trial/riga-hop.pub
scp lp2ln-riga:lp2ln-opus-trial/riga/endpoint.pub "$Lab\riga-endpoint.pub"
```

Команды переносят только файлы `*.pub`. Каждый процесс читает свои закрытые
ключи там, где их создали. Relay получает два hop-идентификатора. Конечные узлы
также закрепляют endpoint-идентификаторы друг друга.

### Запуск

1. В Париже из каталога `$HOME/lp2ln-opus-trial` запустите relay. Ниже он
   слушает все IPv4-интерфейсы на выделенном порту. При необходимости подставьте
   конкретный адрес тестового интерфейса. Дождитесь строки `RTC_RELAY_READY`.

   ```sh
   ./probe relay paris pc-hop.pub riga-hop.pub 0.0.0.0:45883 10 relay.json
   ```

2. В Риге из каталога `$HOME/lp2ln-opus-trial` запустите B.

   ```sh
   printf 'Публичный числовой адрес Парижа с портом: '
   read -r relay_addr
   LP2LN_RTC_TELEMETRY="$PWD/b.jsonl" ./probe b riga paris-hop.pub pc-endpoint.pub "$relay_addr" 10 b.json
   ```

3. На ПК из корня проекта запустите A. Размер исходного файла должен покрывать
   выбранную длительность. FFmpeg берёт первый аудиопоток, переводит его в
   одноканальный PCM 48 кГц, S16LE и записывает его локально в новый файл.

   ```powershell
   $Lab = (Resolve-Path .\rtc-wan-trial).Path
   $Audio = Read-Host "Полный путь к локальному аудиофайлу"
   $RelayAddress = Read-Host "Числовой адрес Парижа с портом"
   ffmpeg -nostdin -n -v error -i "$Audio" -map 0:a:0 -vn -ac 1 -ar 48000 -t 10 -f s16le "$Lab\source.pcm"
   if ($LASTEXITCODE -ne 0) { throw "FFmpeg не подготовил PCM" }
   $env:LP2LN_RTC_PCM = "$Lab\source.pcm"
   $env:LP2LN_RTC_TELEMETRY = "$Lab\a.jsonl"
   & .\target\release\lp2ln-rtc-probe.exe a "$Lab\pc" "$Lab\paris-hop.pub" "$Lab\riga-endpoint.pub" "$RelayAddress" 10 "$Lab\a.json"
   ```

Все три роли согласуют одинаковое число секунд. Отчёты и журналы создаются
в новых файлах. ПК сохраняет преобразованный `source.pcm` локально. После
испытания уберите `LP2LN_RTC_PCM` и `LP2LN_RTC_TELEMETRY` из этой сессии
PowerShell или закройте её.

### Телеметрия Риги по SSH

Для живого просмотра запустите в отдельном терминале ПК из корня проекта
до старта ролей. Команда ждёт журнал Риги, переносит уже записанные строки и
добавляет новые по мере записи. Нужен свежий локальный путь `b-live.jsonl`.

```powershell
ssh -T lp2ln-riga 'tail -n +1 -F lp2ln-opus-trial/b.jsonl' | ForEach-Object { Add-Content -LiteralPath .\rtc-wan-trial\b-live.jsonl -Value $_ -Encoding utf8 }
```

В ещё одном терминале ПК:

```powershell
python tools/opus_monitor.py --topology wan --pc .\rtc-wan-trial\a.jsonl --riga .\rtc-wan-trial\b-live.jsonl
```

Остановите `tail` по Ctrl+C после завершения. Если подключение прервалось,
получите окончательный файл, затем откройте его в мониторе:

```powershell
scp lp2ln-riga:lp2ln-opus-trial/b.jsonl .\rtc-wan-trial\b-final.jsonl
python tools/opus_monitor.py --topology wan --pc .\rtc-wan-trial\a.jsonl --riga .\rtc-wan-trial\b-final.jsonl --port 17884
```

## Проверка монитора

```powershell
python -B -m unittest discover -s tools -p test_opus_monitor.py -v
```
