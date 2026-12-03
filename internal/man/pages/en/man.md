# man — Offline manual pages

Every manual page is compiled into the binary in English and Simplified
Chinese; no system `man` database is required.

## Synopsis

      warden man [page]
      warden man --list
      warden man serve --lang zh-CN

## Options

      --list           List available pages
      --lang en|zh-CN  Manual language (defaults to the CLI language)

## Examples

      warden man serve
      warden man --list
      warden man configuration --lang zh-CN
