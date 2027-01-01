---
title: Translating the console
description: How the console's language catalogues work, how to fix a string or add a language, and who looks after each language.
---

# Translating the console

The console ships in twelve languages. Each one is a plain TypeScript file of
strings, so you need no tool, account or service to help: edit the file and
open a pull request.

## What is translated

Navigation, the dashboard's SOC overview, the alert queue, the investigation
queue, cases, hunting, Settings and the MSSP dashboard. Everything else is still in English,
and the console says so: **Settings, Language** lists each surface with how
many of its strings your language covers. Event payloads, identifiers, rule
IDs, MITRE technique IDs and product names are never translated.

## Where the strings live

| File | What it is |
| --- | --- |
| `apps/web/src/lib/i18n/messages/en.ts` | The base catalogue. Every key is defined here first. |
| `apps/web/src/lib/i18n/messages/<code>.ts` | One file per language, same keys, translated values. |
| `apps/web/src/lib/i18n/locales.ts` | The list of languages and their text direction. |

Keys are grouped by screen (`dashboard.*`, `queue.*`, `alerts.*`), so you can
sit down with one screen at a time. `{name}` in a string is a placeholder the
console fills in: keep every placeholder, and move it wherever your grammar
needs it.

## Fix a string

1. Find the key in your language's file and change the value.
2. Run the check from the repository root:

   ```bash
   python3 scripts/check_i18n_keys.py
   ```

3. Open a pull request with a screenshot of the screen in your language if
   you can.

## Translate a missing string

A key in `en.ts` that your file lacks shows in English. The check above lists
those keys by screen. Add them to your file under the same group.

## Add a screen to the catalogue

1. Add the English strings to `en.ts` under a new group named for the screen.
2. Replace each literal in the component with `t('group.key')`, from
   `useLocale()` in `@/components/i18n/LocaleProvider`.
3. Add the group to the list on the language panel
   (`apps/web/src/components/settings/LanguagePanel.tsx`).
4. Translate it in as many languages as you can. A language you leave out
   falls back to English, and the check reports the gap.

The check fails if a key is in a language file but not in `en.ts`, or if no
component renders a key, because both mean a string nobody will ever see.

## Add a language

1. Copy `fr.ts` to `<code>.ts` (an ISO 639-1 code), rename the export and
   translate the values.
2. Add the language to `locales.ts`, with `dir: 'rtl'` if it is written right
   to left, and to the catalogue map in `apps/web/src/lib/i18n/index.ts`.
3. Run the check and the console tests:

   ```bash
   python3 scripts/check_i18n_keys.py
   cd apps/web && pnpm exec vitest run src/lib/i18n src/components/i18n
   ```

## Who looks after each language

Each language needs someone who reads it natively to review changes to its
file. None has an owner yet. If you would like to look after one, open a
[translation issue](https://github.com/beenuar/AiSOC/issues/new?template=translation.yml)
and say which; you will be asked to review pull requests that touch that file.

| Language | File | Owner |
| --- | --- | --- |
| Arabic | `ar.ts` | Looking for an owner |
| Chinese (Simplified) | `zh.ts` | Looking for an owner |
| French | `fr.ts` | Looking for an owner |
| German | `de.ts` | Looking for an owner |
| Hindi | `hi.ts` | Looking for an owner |
| Italian | `it.ts` | Looking for an owner |
| Japanese | `ja.ts` | Looking for an owner |
| Korean | `ko.ts` | Looking for an owner |
| Portuguese | `pt.ts` | Looking for an owner |
| Russian | `ru.ts` | Looking for an owner |
| Spanish | `es.ts` | Looking for an owner |

Strings added by maintainers who do not read the language are a first draft.
Native corrections are the most useful translation contribution there is.
