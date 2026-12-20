<div align="center">

# ● sigcraft
### *CLI для проверки, генерации и переноса PE-сигнатур между билдами*

[![Release](https://github.com/an1zy/sigcraft/actions/workflows/release.yml/badge.svg?style=for-the-badge)](https://github.com/an1zy/sigcraft/actions/workflows/release.yml)
[![Rust](https://img.shields.io/badge/rust-1.75%2B-18181b.svg?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/platform-win32%20%7C%20win64-18181b.svg?style=for-the-badge)](README.ru.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-18181b.svg?style=for-the-badge)](LICENSE)

[English](README.md) · **Русский**

<br/>

<img src="assets/demo.svg" alt="sigcraft demo" width="880" />

</div>

---

Автономный CLI для проверки, генерации и переноса байтовых сигнатур PE32/PE64 между сборками без IDA Pro и x64dbg. Один статический бинарник (~1.1 MB после strip на MSVC).

## Команды

- **`check`**: Проверяет все паттерны из `sigs.toml` по PE (`OK` / `DUP` / `MISS`), печатает RVA и сдвиг (`delta`), возвращает код `1` при ошибках (подходит для CI). Поддерживает экспорт меток `--ida` и `--x64dbg`.
- **`make`**: Строит кратчайшую уникальную сигнатуру по RVA с декодированием через `iced-x86`, сверкой с таблицей `.reloc` и границами функций из PE64 `.pdata` (вайлдкардит переходы, RIP-relative, `disp32` и релоцируемые immediate; не выходит за конец функции; обрезает хвостовые `?`).
- **`migrate`**: Сравнивает `old.dll` и `new.dll`. Переносит `MISS` и `DUP` записи по n-gram индексу нормализованных опкодов, позиционному + LCS скорингу, строковым xref-якорям (`.rdata`/`.data`, ASCII и UTF-16LE) и привязке к началам функций из PE64 `.pdata`, затем заново генерирует и проверяет уникальность сигнатуры в новом билде. При низкой уверенности пишет `CHECK` со списком кандидатов вместо угадывания. Поддерживает экспорт меток `--ida` и `--x64dbg`.
- **`scan`**: Разовый скан для IDA (`?`), x64dbg (`??`), компактного hex или `\x..|mask`.
- **`init`**: Создаёт стартовый `sigs.toml`, при желании сразу из экспортов PE (`--from-exports`).

## Установка

Скачайте бинарник со страницы [Releases](https://github.com/an1zy/sigcraft/releases) или соберите из исходников:

```bash
git clone https://github.com/an1zy/sigcraft
cd sigcraft
cargo build --release
```

## Использование

```bash
# Засеять сигнатуры из экспортов PE (или создать sigs.toml вручную)
sigcraft init sigs.toml --from-exports old.dll --limit 20

# Проверить сигнатуры на сборке
sigcraft check new.dll sigs.toml

# Перенести сломанные/дублирующиеся сигнатуры, сохранить TOML и экспортировать метки
sigcraft migrate old.dll new.dll sigs.toml --write updated.toml --ida labels.py --x64dbg labels.dd64

# Сгенерировать одну сигнатуру по RVA
sigcraft make app.dll 0x142A0 --fmt x64dbg
sigcraft make app.dll 0x142A0 --fmt cpp --stack

# Разовый скан по строке
sigcraft scan app.dll "48 89 5C 24 ? 57 48 83 EC 20"
```

Все команды поддерживают `--json` и `--no-color`.

## `sigs.toml`

```toml
format = "ida"

[[sig]]
name = "find_target"
pattern = "48 89 5C 24 08 57 48 83 EC 20 E8 ? ? ? ?"
rva = "0x142A0"
section = ".text"
```

Форматы вывода: `ida` (`?`), `x64dbg` (`??`), `cpp` (`"\x..", "x?"`), `rust` (`&[Some(0x..), None]`).

## Флаги (`make` / `migrate`)

| Флаг | По умолчанию | Описание |
| --- | --- | --- |
| `--fmt` | `ida` | Формат выходной сигнатуры |
| `--min-bytes` | `5` | Минимальная длина до проверки уникальности |
| `--max-bytes` | `96` | Максимум декодируемых байт |
| `--stack` | выкл | Вайлдкардить `[rsp+disp]` / `[rbp+disp]` |
| `--imm32` | выкл | Вайлдкардить 32-битные immediate (не переходы) |
| `--min-score` | `0.60` | (`migrate`) Минимальная уверенность для автофикса |

## Ограничения

- Только статический анализ: упакованные или виртуализированные секции необходимо предварительно распаковать/дампить.
- `migrate` использует линейный дизасм исполняемых секций и строковые xref. Сильно обфусцированные или полностью переписанные функции помечаются как `CHECK` или `LOST`.

## Разработка

```bash
cargo test
```

## Лицензия

MIT © 2026 [an1zy](https://github.com/an1zy)
