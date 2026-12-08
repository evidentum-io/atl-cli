# BATCH-1: Пакетный режим сопоставляет файл `X` с исходной квитанцией `X.original.atl`

## Metadata

- **Status**: DRAFT
- **Author**: Dmitrii Zatona <dmitrii@zatona.dev>
- **Created**: 2026-12-08
- **Blocked By**: None
- **Версия**: исправление, 0.13.0 → 0.13.1

> **CONSTRAINT**: ни один создаваемый файл не превышает 500 строк. Правило имён — в новом модуле
> `src/verify/receipt_name.rs` (~150 строк с тестами), новые интеграционные тесты — в новом файле
> `tests/cli_batch_original_receipt.rs` (~200 строк). Уже превышающие предел файлы (`src/verify/batch.rs`
> 1146, `src/output/human.rs` 2168, `src/output/json.rs` 2148, `src/cli/args.rs` 1055,
> `src/commands/verify.rs` 658) получают минимальные правки и в этой задаче не делятся.

## 1. Overview

Пакетный режим (`atl-cli verify <dir> <dir>`) сопоставляет файл `X` только с квитанцией `X.atl`
(`src/verify/batch.rs:325-335` `strip_atl_suffix`, `:512-537` сопоставление). Веб-приложение Evidentum
отдаёт исходную квитанцию (выданную при приёме файла) под именем `<name>.original.atl`, текущую — под
`<name>.atl`. Каталог с `X` и `X.original.atl` сейчас даёт `X` → `no_receipt`, `X.original.atl` →
`no_source`, итог `untrusted`, `batch_items_unmatched`, код выхода 3: ничего не проверено.

**Цель**: в пакетном режиме `X.original.atl` — квитанция для `X` наравне с `X.atl`; правило «имя квитанции →
имя файла» живёт в одной точке.

## 2. Scope

**In scope**: правило имён BATCH-1.BEH-1 в одной функции; сопоставление в `match_files_to_receipts` через неё;
две квитанции одного файла, включая `super_root` участников в `Proof:` (BATCH-1.BEH-2); имя квитанции в строках отчёта (BATCH-1.BEH-4); подсказка о
несопоставленных файлах и справка `--help` (BATCH-1.BEH-5); README, CHANGELOG, версия (BATCH-1.BEH-7).

**Out of scope**: одиночный режим (BATCH-1.BEH-6); любые другие имена квитанций (`.orig`, другой регистр и
т. п., см. таблицу BATCH-1.FMT-1); правила вердикта пакета и коды выхода (`BatchVerificationResult::verdict`
не меняется); подписи участников в блоке `consistency` (в нём по-прежнему имя файла-источника, у файла с
двумя квитанциями оно встретится дважды — ветка отказа согласованности через `verify_batch` недостижима,
`batch.rs:128-136`); документация на atl-protocol.org (соглашение об именах там не описано); дозапись
отсутствующей записи 0.13.0 в CHANGELOG.

## 3. Impact Analysis / Related Files

| Файл | Изменение |
|------|-----------|
| `src/verify/receipt_name.rs` (новый) | BATCH-1.BEH-1, константа соглашения BATCH-1.BEH-5, проверка расширения `.atl`; их unit-тесты |
| `src/verify/mod.rs` | `pub mod receipt_name;` |
| `src/verify/batch.rs` | удалить `strip_atl_suffix` (`:325-335`), `has_atl_extension` (`:437-440`) и тест `strip_atl_suffix_boundaries` (`:790-817`, переносится); `match_files_to_receipts` (`:509-537`) сопоставляет через новую функцию; файл может войти в две пары; `#[allow(dead_code)]` у `Error.receipt` (`:47`) снимается |
| `src/output/json.rs` | строка `error` пакета (`:552-565`): `receipt` из `Error.receipt` |
| `src/verify/consistency.rs` | `verify_consistency` (`:227-271`): связь участника с его квитанцией (BATCH-1.BEH-2) |
| `src/output/human.rs` | `print_batch_item` (`:1275-1350`): строка `Receipt:`; `print_batch_result` (`:954-1067`): `super_root` участников по BATCH-1.BEH-2, подсказка `BatchItemsUnmatched` по BATCH-1.BEH-5 |
| `src/commands/verify.rs` | `batch_error` (`:305-309`): соглашение из константы |
| `src/cli/args.rs` | doc-комментарий аргумента `receipt` (`:116-120`) — справка `--help` |
| `README.md` | `:16` тег установки; раздел «Batch mode: unmatched files count» (`:672-687`); раздел «Output changes in 0.13.1» перед `:417` |
| `CHANGELOG.md` | запись `[0.13.1]` под `[Unreleased]` (`:10`) |
| `Cargo.toml`, `Cargo.lock` | версия `0.13.1` |
| `tests/cli_batch_original_receipt.rs` (новый) | интеграционные тесты раздела 9 |

Переиспользуется: обход каталогов `walk_directory`/`classify_entry` (без изменений), `verify_single`, ключи
`OsString` (`batch.rs:508-514`), `display_name::{file_display_name, report_safe}` для вывода имени квитанции.
Новых вариантов `CliError`, кодов причины и полей JSON нет.

## 4. Cleanup & Deprecation

`strip_atl_suffix` и `has_atl_extension` удаляются из `batch.rs` в этой же задаче: их заменяют функции
`receipt_name.rs`, других вызывающих нет (`grep` по `src/`). Тест `strip_atl_suffix_boundaries` переносится
в `receipt_name.rs` с теми же утверждениями. Fallback на старое правило нет: старое правило — первая ветка
BATCH-1.BEH-1.

## 5. Business Logic

Решения:
- **Обе квитанции проверяются**, если для `X` есть и `X.atl`, и `X.original.atl`. Каждая — путь, который
  назвал пользователь; ни одна не подменяет другую; пакет принимается, только если приняты обе (правило
  «valid только когда каждый названный путь проверен и принят», `batch.rs:94-109`). Альтернатива «явная
  ошибка» отвергнута: веб-приложение отдаёт обе квитанции, вход штатный, а ошибка (`error`, код 2) говорит
  «инструмент не смог обработать вход», что неверно. Двойная проверка не требует особого случая в коде —
  она следует из BATCH-1.BEH-1.
- **Старое правило приоритетно**: `A.original.atl` — квитанция файла `A.original`, если такой файл есть
  (так сопоставляет 0.13.0), и только иначе — файла `A`. Так ни одна пара 0.13.0 не меняется
  (BATCH-1.INV-2), а файл с буквальным именем `A.original` не получает ложного опровержения.
- **Одиночный режим не меняется**: путь квитанции задаётся явно, имя не сопоставляется; у `X.original.atl`
  расширение `atl`, предупреждение `args.rs:477-480` не выводится.

## 6. Interfaces

CLI и формат JSON прежние. Пример: каталог `d` с `report.pdf` и `report.pdf.original.atl`,
`atl-cli verify d d --json` → один элемент `{"file":"report.pdf","receipt":"report.pdf.original.atl",…}`,
статус и код выхода — по вердикту этой квитанции.

## 6.5 Identifiers & Boundary Classes

- `BATCH-1.FMT-1` имя исходной квитанции в каталоге квитанций — `<M>.original.atl`, где `<M>` — непустое
  имя файла из множества источников, отобранного обходом каталога источников 0.13.0 (файлы `.atl` в него
  не входят, `batch.rs:491-492`), байт-в-байт (`OsStr`), суффиксы `.original` и `.atl` — строчные. Примеры таблицы ниже — при
  единственном файле-источнике `X`.
- `BATCH-1.INV-1` имя файла-источника из имени квитанции выводит ровно одна функция
  (`src/verify/receipt_name.rs`); `match_files_to_receipts` сопоставляет только через неё; в `src/` нет
  другого кода, выводящего пару по имени.
- `BATCH-1.INV-2` для любых двух каталогов каждая пара, которую образует 0.13.0, образуется и в 0.13.1;
  дополнительная пара возникает только из квитанции, которую 0.13.0 выдавал как `no_source`.
- `BATCH-1.INV-3` каждая квитанция входит ровно в одну пару или в `no_source`; файл-источник — в одну или
  две пары (`X.atl`, `X.original.atl`) или в `no_receipt`.
- `BATCH-1.BEH-1` для квитанции с именем `N.atl` (расширение ровно `atl`, правило обхода 0.13.0): если `N` входит в
  множество источников BATCH-1.FMT-1 — квитанция в паре с `N`; иначе, если у `N` расширение ровно `original`
  и непустая основа `M` (правила `Path::extension`/`file_stem`, как у `strip_atl_suffix`) и `M` входит в него —
  в паре с `M`; иначе — `no_source` (BATCH-1.ERR-1). Снимается не больше одного `.original`.
- `BATCH-1.BEH-2` файл с двумя квитанциями даёт два элемента пакета, каждый проверяется `verify_single`
  независимо и попадает в свою корзину; порядок — элемент `X.atl`, затем `X.original.atl`; счётчики
  `summary` (и `total`) считают элементы, файл с двумя квитанциями учитывается дважды. Участник проверки
  согласованности связан со своей квитанцией: `super_root` в разделе `Proof:` человекочитаемого отчёта
  берётся из результата этой квитанции, а не поиском по имени источника (`human.rs:1004-1024`); подписи
  участников и поля JSON не меняются.
- `BATCH-1.BEH-3` вердикт пакета, `reason_code` и код выхода вычисляются прежними правилами по элементам
  (`BatchVerificationResult::verdict` не меняется, приоритет `invalid` > `error` > `unmatched`);
  пара через `X.original.atl` ничем не отличается от пары через `X.atl`.
- `BATCH-1.BEH-4` строка отчёта называет квитанцию: JSON `items[].receipt` — имя квитанции у проверенных
  элементов (как раньше) и у элемента `error` с известной квитанцией (было `null`); `null` остаётся у
  `no_receipt`, `no_source` и у записи, которую обход не смог классифицировать. Человекочитаемый вывод:
  сразу после строки `[i] <file>` — строка `    Receipt: <name>` у каждого элемента с квитанцией; имя через
  `report_safe(&file_display_name(..))`, как имя файла.
- `BATCH-1.BEH-5` обе подсказки о несопоставленных файлах — в ошибке команды (`commands/verify.rs:305-309`)
  и в человекочитаемом пакетном отчёте при вердикте `BatchItemsUnmatched` (`print_batch_result`,
  `output/human.rs:954-1067`; ветка `print_trust_hint` `:525-529` пакетным режимом не вызывается) —
  называют соглашение `<name> alongside <name>.atl or <name>.original.atl` из одной
  константы в `receipt_name.rs`; справка аргумента `receipt` в `--help` называет обе формы.
- `BATCH-1.BEH-6` одиночный режим не меняется: вывод, предупреждения и код выхода для
  `atl-cli verify X X.original.atl` — как в 0.13.0.
- `BATCH-1.BEH-7` README: тег установки `v0.13.1`; раздел пакетного режима описывает обе формы,
  приоритет BATCH-1.BEH-1, две квитанции (BATCH-1.BEH-2) и что один каталог можно передать дважды
  (`atl-cli verify d d`); раздел «Output changes in 0.13.1» перечисляет изменения BATCH-1.BEH-4.
  CHANGELOG — запись `[0.13.1]`. Версия крейта `0.13.1`.
- `BATCH-1.ERR-1` после успешного обхода обоих каталогов квитанция, не вошедшая в пару по BATCH-1.BEH-1, —
  элемент `no_source`; файл без пар — `no_receipt`; оба считаются `unmatched`; вердикт пакета и код выхода —
  по BATCH-1.BEH-3. Ошибки пустых каталогов (`EmptySourceDirectory`, `EmptyReceiptDirectory`) — как в 0.13.0.

### Boundary classes: BATCH-1.FMT-1

| Class | Example | Decision | Error |
|-------|---------|----------|-------|
| canonical | `X.original.atl` | accept | — |
| case | `X.ORIGINAL.atl`, `X.Original.atl` | reject | BATCH-1.ERR-1 |
| case.extension | `X.original.ATL` — не квитанция, обход 0.13.0 её не берёт | n/a | — |
| whitespace | `X .original.atl`, `X.original .atl` | reject | BATCH-1.ERR-1 |
| alt-spelling | `X.orig.atl`, `X_original.atl`, `X-original.atl` | reject | BATCH-1.ERR-1 |
| alt-spelling.double | `X.original.original.atl` (основа `X.original`, файла нет) | reject | BATCH-1.ERR-1 |
| alt-spelling.plain-pair | `X.original.atl` при файлах `X` и `X.original` — пара с `X.original` | accept | — |
| leading-zeros-sign | имя не число | n/a | — |
| empty | `.original.atl` (основа пуста) | reject | BATCH-1.ERR-1 |
| null-vs-absent | у `X` нет ни `X.atl`, ни `X.original.atl` | reject | BATCH-1.ERR-1 |
| unknown-fields | у имени нет полей | n/a | — |
| duplicate-fields | `X.atl` и `X.original.atl` вместе — два элемента (BATCH-1.BEH-2) | accept | — |
| field-order | у имени нет полей | n/a | — |
| wrong-type | каталог `X.original.atl` — пропускается обходом 0.13.0 до сопоставления | n/a | — |
| range | имя не число | n/a | — |
| fractional | имя не число | n/a | — |
| non-ascii | `X.оriginal.atl` (кириллическая `о`) | reject | BATCH-1.ERR-1 |
| encoding | `X` не UTF-8 (Linux) — сравнение байт `OsStr` | accept | — |
| length | предел длины имени задаёт ФС; файл длиннее не существует | n/a | — |

## 7. Модель отказов и завершение

- **Среда**: локальный процесс CLI (Linux в CI, macOS), без хранилища и сети в изменённом коде.
- **Отказы и реакции**: нечитаемая запись каталога и неразбираемая квитанция — как в 0.13.0 (элемент
  `error`), теперь с именем квитанции (BATCH-1.BEH-4); несопоставленное имя — BATCH-1.ERR-1; вердикт и код
  выхода — по BATCH-1.BEH-3.
  Сочетания сбоев — n/a: нового состояния и внешних вызовов нет.
- **Граница гарантий**: сопоставление только по именам BATCH-1.BEH-1; содержимое квитанции, её «исходность»
  и связь двух квитанций одного файла не проверяются — каждая проверяется как самостоятельная квитанция.
- **Статическая приёмка кода**: раздел 8. **Допуск к выпуску**: CI зелёный на PR (fmt, clippy
  `-D warnings`, `cargo test --all-targets --no-fail-fast`, MSRV `cargo check`), затем тег `v0.13.1`.

## 8. Acceptance Criteria

- [ ] Каталог из `test_data/batch/consistent` с квитанциями, переименованными в `<name>.original.atl`: JSON
  совпадает с прогоном исходных `.atl`, кроме `items[].receipt`; `summary.unmatched` = 0; код выхода тот же
  (BATCH-1.BEH-1, BATCH-1.BEH-3).
- [ ] Каталог с `X`, `X.atl` и `X.original.atl`: два элемента в порядке BATCH-1.BEH-2, `summary.total` = 2;
  если `X.original.atl` повреждена (неверный `payload_hash`) — пакет `invalid`, код 1; если не разбирается —
  элемент `error` с `receipt` = `X.original.atl`, код 2 (BATCH-1.BEH-2, BATCH-1.BEH-3, BATCH-1.BEH-4).
- [ ] Unit-тест: два участника согласованности с одним именем источника и разными `super_root` — каждая
  строка `Proof:` несёт `super_root` своей квитанции (BATCH-1.BEH-2).
- [ ] `atl-cli verify d d`, где `d` содержит `X` и `X.original.atl`: пара образована, `unmatched` = 0
  (BATCH-1.BEH-1, BATCH-1.BEH-7).
- [ ] Каждая строка таблицы BATCH-1.FMT-1 с `accept`/`reject` покрыта unit-тестом функции имён или
  `match_files_to_receipts`; `reject` даёт несопоставление по BATCH-1.ERR-1; пример `alt-spelling.plain-pair` образует пару с `X.original`, а `X`
  остаётся без этой квитанции (BATCH-1.INV-2, BATCH-1.INV-3).
- [ ] Перенесённые утверждения `strip_atl_suffix_boundaries` и все существующие тесты сопоставления
  (`batch.rs:738-910`, в т. ч. `a_receipt_for_a_receipt_is_reported_unmatched`) проходят без изменения
  ожиданий (BATCH-1.INV-2).
- [ ] Человекочитаемый пакетный вывод: строка `Receipt:` у проверенных элементов и у `error` с квитанцией;
  имя с управляющим символом экранируется (Unix) (BATCH-1.BEH-4).
- [ ] Обе подсказки берут текст из одной константы, и фактический вывод CLI (ошибка команды и
  человекочитаемый пакетный отчёт) содержит `<name>.original.atl`; `--help` называет обе
  формы (BATCH-1.BEH-5). `strip_atl_suffix`, `has_atl_extension` в `batch.rs` отсутствуют (BATCH-1.INV-1).
- [ ] Одиночный режим: существующие тесты `cli_verify_single.rs` проходят без изменений (BATCH-1.BEH-6).
- [ ] README, CHANGELOG, `Cargo.toml`/`Cargo.lock` содержат сведения BATCH-1.BEH-7.
- [ ] Ни один созданный файл не превышает 500 строк; `cargo fmt --check`, `cargo clippy --all-targets
  -- -D warnings`, `cargo test --no-fail-fast` по крейту чисты.

## 9. Test Plan

- **Unit (`receipt_name.rs`)**: строка таблицы BATCH-1.FMT-1 — тест, например
  `should_pair_original_receipt_with_source`, `should_prefer_plain_pair_when_source_has_original_suffix`,
  `should_strip_only_one_original_suffix`, `should_not_pair_empty_stem`,
  `should_not_pair_uppercase_original_suffix`, `should_pair_non_utf8_name` (`#[cfg(unix)]`); перенесённые
  утверждения `strip_atl_suffix_boundaries`. Наличие файла-источника — входной предикат функции (принадлежность множеству
  источников BATCH-1.FMT-1), без ФС.
- **Unit (`batch.rs`)**: `should_match_source_with_both_receipts_plain_first` (`TempDir`, BATCH-1.BEH-2,
  BATCH-1.INV-3).
- **Unit (`human.rs`)**: `should_take_super_root_from_own_receipt_when_source_names_repeat` (BATCH-1.BEH-2).
- **Integration (`tests/cli_batch_original_receipt.rs`, `assert_cmd`)**: пункты 1, 2, 4, 7 и 8 раздела 8 (подсказки — по фактическому выводу), например
  `should_verify_original_receipt_like_plain_receipt`, `should_refute_batch_when_original_receipt_tampered`,
  `should_name_receipt_in_error_row`, `should_pair_when_one_directory_given_twice`. Фикстуры —
  `test_data/batch/consistent` и `test_data/receipts/valid`, копируются в `TempDir`; без сети, без времени.

## 10. Risks & Rollout

- Изменение вывода: в JSON у `error` с известной квитанцией `receipt` больше не `null`; в человекочитаемом
  пакетном выводе — новая строка `Receipt:`. Полей не убавилось; описывается в README (BATCH-1.BEH-7).
- Файл с двумя квитанциями учитывается в `summary` дважды; участие квитанций в проверке согласованности и
  группировка — по существующим условиям `verify_batch` и `verify_consistency`.
- Порядок: код и документация одним PR → CI → merge → тег `v0.13.1`. Откат — откат релиза, данных нет.

## 11. Open Questions

- Нет блокирующих. На решение владельцу: (1) две квитанции одного файла проверяются обе, а не ошибка;
  (2) приоритет старого правила для файлов с именем `A.original`; (3) метки участников `consistency` у файла
  с двумя квитанциями не различаются — вне задачи.
