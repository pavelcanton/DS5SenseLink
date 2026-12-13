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
    r"|//[^/\r\n\"'\s]+/|/(?:Users|home)/|/mnt/[a-z]/|~[\\/]"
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
    r"|file://|(?:(?<!:)//[?.]|/\?\?)/|//[^/\r\n\s]+/|/(?:Users|home)/|/mnt/[a-z]/|~[\\/]|%[A-Za-z_]|--?[A-Za-z])"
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
_KV_SENS_AHEAD = (
    r"(?:(?:api|private)[ \t\u00a0]+key[ \t\u00a0]*[:=]"
    r"|serial[ \t\u00a0]+(?:no|num|number)[ \t\u00a0]*[:=#]"
    r"|mac[ \t\u00a0]+addr(?:ess(?:es)?|s)?[ \t\u00a0]*[:=#]|bearer[ \t\u00a0]+\S"
    r"|[\w.-]{0,32}(?:serial|api_?key|token|pass(?:wd|word)?|secret|private_?key|auth(?:orization)?"
    r"|cookie|cred(?:ential)?|mac(?:s|addr(?:ess(?:es)?|s)?)?"
    r"|(?<![A-Za-z0-9])(?:s/n|s_n|sn|pwd)(?![A-Za-z]))[\w.-]{0,24}[ \t\u00a0]*[:=#])"
)
_KV_KEY_AHEAD = (
    rf"(?:{_KV_SENS_AHEAD}|[\w.-]{{1,48}}(?:/[\w.-]{{1,32}})?(?:\*{{1,3}})?[ \t\u00a0]*:)"
)
_ANY_EQ_AHEAD = r"(?:[\w.-]{1,48}=)"
_COMMA_SAFE = rf",(?=[^{_PATH_STOP}])(?!{_KV_KEY_AHEAD})(?!{_ANY_EQ_AHEAD})"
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
    rf"(?:{_PROSE_STOPWORDS})(?![ \t]+(?!{_NEXT_PATH_OR_FLAG})(?![^\s/]+/){_TITLE_WORD})"
)
_FILE_EXT_BEFORE_PROSE = (
    rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})+\.[A-Za-z][A-Za-z0-9]{{1,9}}[ \t]+{_PROSE_STOPWORDS}"
)
_SLASH_PROSE_PAIR = (
    r"(?:read/write|on/off|yes/no|true/false|in/out|up/down|and/or|pass/fail|ok/error"
    r"|min/max|left/right|get/post|open/close|start/stop|enable/disable|wired/wireless"
    r"|wired/bluetooth|bluetooth/usb|usb/bt|tcp/udp|http/https|ipv4/ipv6|x86/x64|win/mac"
    r"|l2/r2|r2/l2|l1/r1|r1/l1)(?=$|[\s/,.;:!?)\]}])"
)
_FS_CONFIRM_AFTER = r"(?=[^\s\\/\"'<>|;,\)\]\}\r\n])"
_BS_DIR_SEG = (
    rf"(?:(?!{_KV_KEY_AHEAD})(?!{_FILE_EXT_BEFORE_PROSE}){_DIR_UNIT}"
    rf"(?:,?[ \t]+(?!{_NEXT_PATH_OR_FLAG})(?!{_KV_KEY_AHEAD})(?!{_FILE_EXT_BEFORE_PROSE})"
    rf"(?!{_ACRONYM_SLASH}){_DIR_UNIT}){{0,12}}(?:\\\\|\\))"
)
_FS_DIR_PLAIN = (
    rf"(?:(?!{_KV_KEY_AHEAD})(?!{_FILE_EXT_BEFORE_PROSE})(?!{_ACRONYM_SLASH})(?!{_DATE_SLASH})"
    rf"(?!{_SLASH_PROSE_PAIR}){_DIR_UNIT}(?:,?[ \t]+(?!{_NEXT_PATH_OR_FLAG})(?!{_KV_KEY_AHEAD})"
    rf"(?!{_PROSE_STOPWORDS})(?!{_FILE_EXT_BEFORE_PROSE})(?!{_ACRONYM_SLASH})"
    rf"(?!{_DATE_SLASH})(?!{_SLASH_PROSE_PAIR}){_DIR_UNIT}){{0,12}}/)"
)
_FS_DIR_STOP_CONFIRMED = (
    rf"(?:(?<=/)|(?<=:\\))(?:(?!{_KV_KEY_AHEAD})(?!{_FILE_EXT_BEFORE_PROSE})(?!{_ACRONYM_SLASH})"
    rf"(?!{_DATE_SLASH})(?!{_SLASH_PROSE_PAIR}){_DIR_UNIT}(?:,?[ \t]+(?!{_NEXT_PATH_OR_FLAG})"
    rf"(?!{_KV_KEY_AHEAD})(?!{_PROSE_VERBS})(?!{_FILE_EXT_BEFORE_PROSE})(?!{_ACRONYM_SLASH})"
    rf"(?!{_DATE_SLASH})(?!{_SLASH_PROSE_PAIR}){_DIR_UNIT}){{1,12}}/{_FS_CONFIRM_AFTER})"
)
DIR_SEGMENT = rf"(?:{_BS_DIR_SEG}|{_FS_DIR_PLAIN}|{_FS_DIR_STOP_CONFIRMED})"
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
    r"|[^\\/\r\n\s\"',;:|<>?*]+(?:\\\\|[\\/]))|/(?:Users|home)/|/mnt/[a-z]/)"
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
    rf"%(?:{_ENV_VAR_PAT})%(?:\\\\|[\\/])" + DIR_SEGMENT + r"*" + FINAL_SEGMENT, re.IGNORECASE
)

__all__ = [
    "DIR_SEGMENT", "ENV_PATH_RE", "ENV_PII_RE", "ESCAPED_QUOTED_PATH_DQ_RE", "FINAL_SEGMENT",
    "JSON_ESC_LB", "PATH_PII_RE", "PATH_SEP", "QUOTED_PATH_DQ_RE", "QUOTED_PATH_SQ_RE",
    "TILDE_PATH_RE",
]
