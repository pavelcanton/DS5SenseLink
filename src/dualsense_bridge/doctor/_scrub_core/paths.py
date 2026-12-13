"""Pure-stdlib Windows/POSIX/UNC/env local path regex grammar for Zero-PII scrubbing."""

from __future__ import annotations

import re

_WIN_SYS_ROOTS = r"(?:Device|SystemRoot|Users|Windows|ProgramData|Program Files(?: \(x86\))?)"
_QUOTED_PATH_PREFIX = (
    r"(?:(?:\\\\\\\\[?.]|\\\\\?\?)\\\\(?:UNC\\\\[^\\\r\n\"'\s]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\"'\s]+\\\\)?"
    rf"|\\\\{_WIN_SYS_ROOTS}\\\\|\\\\\\\\[^\\\r\n\"'\s]+\\\\(?:\\\\)?"
    r"|\\\\[?.]\\(?:UNC\\[^\\\r\n\"'\s]+\\|Volume\{[0-9A-Fa-f-]+\}\\|[A-Za-z]:[\\/])?"
    rf"|\\\\[^\\\r\n\"'\s]+\\|(?:\\/|/\\)[^\\/\r\n\"'\s]+[\\/]|\\(?:{_WIN_SYS_ROOTS}|\?\?)\\"
    r"|[A-Za-z]:(?:\\\\|[\\/]|[^\\/\r\n\"'\s]+(?:\\\\|[\\/]))"
    r"|file://|(?:(?<!:)//[?.]|/\?\?)/(?:UNC/[^\\/\r\n\"'\s]+/|Volume\{[0-9A-Fa-f-]+\}/|[A-Za-z]:[\\/])?"
    r"|//[^/\r\n\"'\s]+/|/(?:Device|Users|home)/|/mnt/[a-z]/|~[\\/]"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%(?:\\\\|[\\/]))"
)
ESCAPED_QUOTED_PATH_DQ_RE = re.compile(
    r'(?<!\\)\\"(?:' + _QUOTED_PATH_PREFIX
    + r'(?>\\\\\\\\|\\\\\\"|\\\\(?!\\")|\\[^\\"\r\n]|[^"\\\r\n])*+'
    + r'|%[A-Za-z_][A-Za-z0-9_()]*%)\\"',
    re.IGNORECASE,
)
QUOTED_PATH_DQ_RE = re.compile(
    r'(?<!\\)"(?:' + _QUOTED_PATH_PREFIX
    + r'(?:\\"(?![\s,;.)\]}]|$)|\\[^"\r\n]|\\(?=")|[^\\\r\n"])++|%[A-Za-z_][A-Za-z0-9_()]*%)"',
    re.IGNORECASE,
)
QUOTED_PATH_SQ_RE = re.compile(
    r"'(?:" + _QUOTED_PATH_PREFIX
    + r"(?:[^\r\n']|'(?=[A-Za-z0-9\\]))+|%[A-Za-z_][A-Za-z0-9_()]*%)'",
    re.IGNORECASE,
)
_NEXT_PATH_OR_FLAG = (
    r"(?:[A-Za-z]:(?:\\\\|[\\/])|\\\\|(?:\\/|/\\)[^\\/\r\n\s]+[\\/]"
    rf"|\\\\{_WIN_SYS_ROOTS}\\\\|\\(?:{_WIN_SYS_ROOTS}|\?\?)\\"
    r"|(?:USB|HID)(?:\\\\|[\\#])VID_|BTH(?:ENUM|HFENUM|LE(?:DEVICE)?|MODEM)?(?:\\\\|[\\#])"
    r"|file://|(?:(?<!:)//[?.]|/\?\?)/|//[^/\r\n\s]+/|/(?:Device|Users|home)/|/mnt/[a-z]/|~[\\/]|%[A-Za-z_]|--?[A-Za-z])"
)
_PROSE_VERBS = (
    r"(?-i:does|has|have|missing|failed|uses|using|into|onto|via"
    r"|недоступен|недоступна|недоступно|отсутствует)\b"
)
_PROSE_STOPWORDS = (
    rf"(?:{_PROSE_VERBS}|(?:and|or|in|on|at|to|for|from|with|by|is|was|are|not|of|the|as|if|when"
    r"|не|и|в|на|с|по|из|к|от|для|при|как|что|или|но|а|у|о|до|за|без|под|над"
    r"|был|была|было|были|найден|найдена|найдено|удалён|удален|открыт|закрыт)\b)"
)
_PATH_STOP = r"\s\\/\r\n\"',;:|<>?*()`«»「」『』【】（）“”„‘’"
_KV_KEY_AHEAD = (
    r"(?:(?:api|private)[ \t\u00a0]+key[ \t\u00a0]*[:=]"
    r"|(?:serial[ \t\u00a0]+(?:no|num|number)"
    r"|mac[ \t\u00a0]+addr(?:ess(?:es)?|s)?)[ \t\u00a0]*[:=#]"
    r"|bearer[ \t\u00a0]+\S|[\w.-]{1,48}(?:/[\w.-]{1,32})?(?:\*{1,3})?[ \t\u00a0]*:"
    r"|[\w.-]{0,32}(?:serial|mac|s/n|sn)[\w.-]{0,16}[ \t\u00a0]*#)"
)
_ANY_EQ_AHEAD = r"(?:[\w.-]{1,48}=)"
_COMMA_SAFE = rf",(?=[^{_PATH_STOP}])(?!\w[\w./ -]{{0,32}}[:=#])"
_ATOM_CHAR = (
    rf"(?:[^{_PATH_STOP}.!]|[.!](?![\s)\]}}]|$)|['\u2019`](?=\w)"
    rf"|(?<=[sS])['\u2019](?=[ \t]+\w|[\\/])|{_COMMA_SAFE})"
)
_BALANCED_PAREN = rf"\([^{_PATH_STOP}]+(?:[ \t]+[^{_PATH_STOP}]+){{0,12}}\)"
_SEG_UNIT = rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})+"
_DIR_UNIT = (
    rf"(?:[^{_PATH_STOP}]|['\u2019`](?=\w)|(?<=[sS])['\u2019](?=[ \t]+\w|[\\/])"
    rf"|{_COMMA_SAFE}|{_BALANCED_PAREN})+"
)
PATH_SEP = r"(?:\\\\|[\\/])"
_ACRONYM_SLASH = (
    r"(?-i:(?:[A-Z]{1,8}|[A-Z][a-z]{1,12}[A-Z][A-Za-z]{0,12})"
    r"/[A-Z0-9][A-Z0-9-]{0,10})(?=$|[\s,;!?)\]}]|(?:\.(?=$|\s)))"
)
_DATE_SLASH = r"(?:\d{1,2}/\d{1,2}/\d{2,4}\b)"
_TITLE_WORD = r"(?-i:[A-Z\u0401\u0410-\u042f][A-Za-z\u0401\u0451\u0410-\u044f]*)"
_STOPWORD_NOT_TITLE = (
    rf"(?:{_PROSE_STOPWORDS})(?![ \t]+(?!{_NEXT_PATH_OR_FLAG})"
    r"(?!(?:[^\s/]+[ \t]+){0,2}[^\s/]+/)" + rf"{_TITLE_WORD})"
)
_FILE_EXT_BEFORE_PROSE = (
    rf"[^\s\\/\"'<>|;,\)\]\}}\r\n]+\.[A-Za-z][A-Za-z0-9]{{1,9}}[ \t]+{_PROSE_STOPWORDS}"
)
_FS_TOK = r"[^\s\\/\"'<>|;,\)\]\}\r\n]"
_FS_FILE_IDENT = (
    rf"(?:{_FS_TOK}+(?:[ \t]+{_FS_TOK}+){{0,5}}\.[A-Za-z][A-Za-z0-9]{{0,9}}"
    r"(?=$|[\s\"'.,;:!?)\]}])"
    rf"|{_FS_TOK}*_{_FS_TOK}+"
    rf"|(?-i:[A-Z\u0401\u0410-\u042f][a-z\u0451\u0430-\u044f]+[A-Z\u0401\u0410-\u042f]{_FS_TOK}*))"
)
_FS_CONFIRM_AFTER = (
    rf"(?=(?:{_FS_TOK}+(?:[ \t]+{_FS_TOK}+){{0,3}}[\\/]){{0,3}}{_FS_FILE_IDENT})"
)
_DIR_CONT_GUARD = (
    rf",?[ \t]+(?!{_NEXT_PATH_OR_FLAG})(?!{_KV_KEY_AHEAD})"
    rf"(?!{_FILE_EXT_BEFORE_PROSE})(?!{_ACRONYM_SLASH})"
)
_BS_DIR_SEG = rf"(?:{_DIR_UNIT}(?:{_DIR_CONT_GUARD}{_DIR_UNIT}){{0,12}}(?:\\\\|\\))"
_FS_DIR_TAIL = (
    rf"(?:(?:{_DIR_CONT_GUARD}(?!{_PROSE_STOPWORDS})(?!{_DATE_SLASH}){_DIR_UNIT}){{0,12}}/"
    rf"|(?:{_DIR_CONT_GUARD}(?!{_PROSE_VERBS})(?!{_DATE_SLASH}){_DIR_UNIT}){{1,12}}"
    rf"/{_FS_CONFIRM_AFTER})"
)
DIR_SEGMENT = (
    rf"(?:(?!{_KV_KEY_AHEAD})(?!{_FILE_EXT_BEFORE_PROSE})"
    rf"(?:{_BS_DIR_SEG}|(?!{_ACRONYM_SLASH})(?!{_DATE_SLASH}){_DIR_UNIT}{_FS_DIR_TAIL}))"
)
_NO_EXT_WORD = (
    rf"(?!{_NEXT_PATH_OR_FLAG})(?!{_KV_KEY_AHEAD})(?!{_ANY_EQ_AHEAD})(?:[^{_PATH_STOP}.]"
    rf"|['\u2019`](?=\w)|(?<=[sS])['\u2019](?=[ \t]+\w|[\\/])|{_BALANCED_PAREN})+"
)
_EXT_WORD = (
    rf"(?!{_KV_KEY_AHEAD})(?!{_ANY_EQ_AHEAD})(?!\d+\.\d+(?=$|[\s,.;:!?)\]}}]))"
    rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})*\.[A-Za-z0-9]{{1,10}}"
    r"(?=$|[\s\"',;:|<>?*().,;!`«»「」『』【】（）“”„‘’])"
)
_EXT_PATTERN = rf"(?:{_NO_EXT_WORD}[ \t]+){{0,5}}{_EXT_WORD}"
_TAIL_WORD = (
    rf"(?!{_STOPWORD_NOT_TITLE})(?!{_NEXT_PATH_OR_FLAG})(?!{_KV_KEY_AHEAD})"
    rf"(?!{_ANY_EQ_AHEAD})(?!{_ACRONYM_SLASH})(?![-—–](?:\s|$)){_SEG_UNIT}"
)
FINAL_SEGMENT = rf"(?:{_EXT_PATTERN}|{_SEG_UNIT}(?:[ \t]+{_TAIL_WORD}){{0,4}})?"
JSON_ESC_LB = (
    r"(?:(?<=\\[nrtfb])|(?<=\\u000[0-9A-Fa-f])|(?<=\\u001[0-9A-Fa-f])"
    r"|(?<=\\u0020)|(?<=\\u0085)|(?<=\\u00[Aa]0)|(?<=\\u202[89]))"
)
PATH_PII_RE = re.compile(
    r"(?:(?:\\\\\\\\[?.]|\\\\\?\?)\\\\(?:UNC\\\\[^\\\r\n\s\"',;:|<>?*]+\\\\"
    r"|Volume\{[0-9A-Fa-f-]+\}\\\\|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\s\"',;:|<>?*]+\\\\)?"
    rf"|(?:(?<![A-Za-z0-9_])|{JSON_ESC_LB})(?:\\\\{_WIN_SYS_ROOTS}\\\\"
    r"|\\\\\\\\[^\\\r\n\s\"',;:|<>?*]+\\\\|\\\\[^\\\r\n\s\"',;:|<>?*]+\\)"
    r"|(?:\\\\[?.]|\\\?\?)\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|Volume\{[0-9A-Fa-f-]+\}\\"
    r"|[A-Za-z]:[\\/])?"
    rf"|(?:\\/|/\\)[^\\/\r\n\s\"',;:|<>?*]+[\\/]|\\{_WIN_SYS_ROOTS}\\"
    r"|file://(?:/?[A-Za-z]:(?:\\\\|[\\/])|[^/\r\n\s\"',;:|<>?*]+/|/)"
    rf"|(?:(?<![A-Za-z0-9_])|{JSON_ESC_LB})(?:[A-Za-z]:(?:\\\\|[\\/]"
    r"|[^\\/\r\n\s\"',;:|<>?*]+(?:\\\\|[\\/]))|/(?:Device|Users|home)/|/mnt/[a-z]/)"
    r"|(?:(?<!:)//[?.]|(?<![A-Za-z0-9_:/])/\?\?)/(?:UNC/[^\\/\r\n\s\"',;:|<>?*]+/"
    r"|Volume\{[0-9A-Fa-f-]+\}/|[A-Za-z]:[\\/])?"
    rf"|(?<!:)//[^/\r\n\s\"',;:|<>?*]+/|(?:(?<![A-Za-z0-9_~])|{JSON_ESC_LB})~(?:\\\\|[\\/])"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%(?:\\\\|[\\/]))" + DIR_SEGMENT + r"*" + FINAL_SEGMENT,
    re.IGNORECASE,
)
_ENV_VAR_PAT = (
    r"USERPROFILE|USERNAME|HOMEPATH|HOMEDRIVE|APPDATA|LOCALAPPDATA|TEMP|TMP|HOME|COMPUTERNAME"
    r"|USERDOMAIN|USERDNSDOMAIN|LOGONSERVER|ONEDRIVE|ONEDRIVECONSUMER|ONEDRIVECOMMERCIAL"
    r"|PUBLIC|PROGRAMDATA|SYSTEMROOT|WINDIR"
)
ENV_PII_RE = re.compile(rf"%(?:{_ENV_VAR_PAT})%", re.IGNORECASE)
TILDE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_~])~[\\/](?:[^\s'\"<>|;,?*`«»「」『』【】（）“”„‘’\\]|\\(?!\"))*+"
)
ENV_PATH_RE = re.compile(
    rf"%(?:{_ENV_VAR_PAT})%(?:\\\\|[\\/])"
    r"(?:[^\s'\"<>|;,?*`«»「」『』【】（）“”„‘’\\]|\\(?!\"))*+",
    re.IGNORECASE,
)

__all__ = [
    "DIR_SEGMENT", "ENV_PATH_RE", "ENV_PII_RE", "ESCAPED_QUOTED_PATH_DQ_RE", "FINAL_SEGMENT",
    "JSON_ESC_LB", "PATH_PII_RE", "PATH_SEP", "QUOTED_PATH_DQ_RE", "QUOTED_PATH_SQ_RE",
    "TILDE_PATH_RE",
]
