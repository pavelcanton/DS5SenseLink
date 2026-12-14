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
_UI_VERBS = (
    r"(?-i:check|verify|see|open|run|use|switch|select|choose|set|enable|disable|restart|toggle|try"
    r"|проверьте|откройте|выберите|переключите|используйте|смотрите|включите|отключите)(?=[ \t]+)"
)
_UI_ACR = r"(?:USB|BT|DSX|OBS|HID|TCP|UDP|LED|L2|R2|PS5|DS5|API|CLI|UI|UX)"
_UI_TOK = r"(?:[A-Z]?[a-z0-9-]{1,10}|[A-Z0-9]{1,5})"
_UI_LOW = r"(?:ok|warn|error|info|debug|pass|fail|low|mid|high|on|off)"
_TRIAD_END = r"(?=$|[\s,;!?)\]}]|(?:\.(?=$|\s)))"
_UI_SLASH_TRIAD = (
    rf"(?-i:{_UI_ACR}(?:/{_UI_TOK}){{2}}|(?:{_UI_TOK}/){{2}}{_UI_ACR}"
    rf"|(?:{_UI_LOW}/){{2}}{_UI_LOW}){_TRIAD_END}"
)
_PROSE_VERBS = (
    r"(?-i:does|has|have|missing|failed|uses|using|into|onto|via|недоступ[а-я]+|отсутствует)\b"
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
    r"|bearer[ \t\u00a0]+\S|s/n[ \t\u00a0]*[:=#]|[\w.-]{1,48}(?:\*{1,3})?[ \t\u00a0]*:"
    r"|[\w.-]{0,32}(?:serial|mac|sn)[\w.-]{0,16}[ \t\u00a0]*#)"
)
_ANY_EQ_AHEAD = r"(?:[\w.-]{1,48}=)"
_COMMA_SAFE = rf",(?=[^{_PATH_STOP}])(?!\w[\w./ -]{{0,32}}[:=#])"
_ATOM_CHAR = (
    rf"(?:[^{_PATH_STOP}.!]|[.!](?![\s)\]}}]|$)|['\u2019`](?=\w)"
    rf"|(?<=[sS])['\u2019](?=[ \t]+\w|[\\/])|{_COMMA_SAFE})"
)
_BALANCED_PAREN = rf"\([^{_PATH_STOP}]+(?:,?[ \t]+[^{_PATH_STOP}]+){{0,12}}\)"
_SEG_UNIT = rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})+"
_DIR_UNIT = (
    rf"(?:[^{_PATH_STOP}.!]|[.!](?![\s)\]}}]|$)|['\u2019`](?=\w)"
    rf"|(?<=[sS])['\u2019](?=[ \t]+\w|[\\/])|{_COMMA_SAFE}|{_BALANCED_PAREN})+"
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
    r"[^\s\\/\"'<>|;,\)\]\}\r\n]+\.[A-Za-z][A-Za-z0-9]{1,9}"
    rf"(?:,[ \t]+|[ \t]+(?:[-—–](?=[ \t]|$)|{_PROSE_STOPWORDS}|{_UI_VERBS}))"
)
_FS_R2_TOK = r"[^\s\\/\"'<>|;,\(\)\[\]\{\}\r\n.]"
_FS_R2_ATOM = rf"(?:{_FS_R2_TOK}|\.(?=\w))"
_FS_R2_PAREN = r"\([^\r\n\\/\"'<>|;\(\)]{1,40}\)"
_FS_R2_UNIT = rf"(?:{_FS_R2_ATOM}|{_FS_R2_PAREN})+"
_FS_R2_SEG = (
    rf"{_FS_R2_UNIT}(?:,?[ \t]+(?:(?:of|from|for|and|&|для|из|от|и)[ \t]+{_FS_R2_UNIT}"
    rf"|(?!{_PROSE_STOPWORDS})(?!{_ACRONYM_SLASH}){_FS_R2_UNIT})){{0,3}}"
)
_FS_SENT_CONT = (
    r"(?:is|was|are|were|has|have|had|does|did|can|may|could|would|should|must|cannot|not"
    r"|and|or|in|on|at|to|for|from|with|by|contains?|access|permission"
    r"|failed|missing|denied|locked|corrupt|invalid|empty|exists|moved|deleted|opened|closed"
    r"|не|и|в|на|с|по|из|к|от|для|при|или|но|был|была|было|были|доступ[а-я]*"
    r"|отсутствует|недоступ[а-я]+|заблокирован[аоы]?|поврежд[её]н[аоы]?"
    r"|найден[аоы]?|удал[её]н[аоы]?|открыт[аоы]?|закрыт[аоы]?)\b"
)
_FS_CONFIRM_MULTI_OR_FILE = (
    rf"(?=(?:{_FS_R2_SEG}(?:\.[A-Za-z][A-Za-z0-9]{{0,9}}(?=$|[\s\"'.,;:!?)\]}}])"
    rf"|(?!(?:/{_FS_R2_ATOM}+)?/{_FS_R2_TOK}+[ \t]+(?!{_FS_SENT_CONT})"
    r"(?-i:[a-z\u0430-\u044f\u0451]{3,})\b)"
    rf"/{_FS_R2_ATOM}+)"
    rf"|{_FS_R2_TOK}*_{_FS_R2_TOK}+(?=$|[ \t]*(?:$|[,;:!?)\]\}}\r\n])"
    r"|[ \t]+(?:and|or|is|was|in|for|with|to|и|или|в|на|с|для)\b)))"
)
_FS_LEAF_EOS = (
    rf"(?={_FS_R2_TOK}+(?:[ \t]*(?:$|[,;:!?)\]\}}\r\n\"'—–])"
    rf"|[ \t]+(?:{_PROSE_VERBS}|(?:failed|denied|locked)\b)))"
)
_DIR_CONT_GUARD = (
    rf",?[ \t]+(?!{_NEXT_PATH_OR_FLAG})(?!{_KV_KEY_AHEAD})(?!{_ANY_EQ_AHEAD})"
    rf"(?!{_ACRONYM_SLASH})"
)
_FS_CONT_GUARD = (
    rf"[ \t]+(?!{_NEXT_PATH_OR_FLAG})(?!{_KV_KEY_AHEAD})(?!{_ANY_EQ_AHEAD})"
    rf"(?!{_ACRONYM_SLASH})(?![-—–](?=[ \t]|$))"
)
_BS_DIR_SEG = rf"(?:{_DIR_UNIT}(?:{_DIR_CONT_GUARD}{_DIR_UNIT}){{0,12}}(?:\\\\|\\))"
_FS_DIR_TAIL = (
    rf"(?:(?:{_FS_CONT_GUARD}(?!{_PROSE_STOPWORDS})(?!{_DATE_SLASH}){_DIR_UNIT}){{0,12}}"
    rf"(?:/|[ \t]+(?:and|&|и)[ \t]+{_DIR_UNIT}/{_FS_LEAF_EOS})"
    rf"|(?:{_DIR_CONT_GUARD}(?!{_PROSE_VERBS})(?!{_UI_VERBS})(?!{_DATE_SLASH})"
    rf"(?!{_UI_SLASH_TRIAD}){_DIR_UNIT}){{1,12}}/{_FS_CONFIRM_MULTI_OR_FILE})"
)
DIR_SEGMENT = (
    rf"(?:(?!{_FILE_EXT_BEFORE_PROSE})"
    rf"(?:{_BS_DIR_SEG}|(?!{_ACRONYM_SLASH})(?!{_DATE_SLASH}){_DIR_UNIT}{_FS_DIR_TAIL}))"
)
_NO_EXT_WORD = (
    rf"(?!{_NEXT_PATH_OR_FLAG})(?!{_KV_KEY_AHEAD})(?!{_ANY_EQ_AHEAD})(?:[^{_PATH_STOP}.]"
    rf"|['\u2019`](?=\w)|(?<=[sS])['\u2019](?=[ \t]+\w|[\\/])|{_BALANCED_PAREN})+"
)
_EXT_WORD = (
    rf"(?!{_ANY_EQ_AHEAD})(?!\d+\.\d+(?=$|[\s,.;:!?)\]}}]))"
    rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})*\.[A-Za-z0-9]{{1,10}}"
    r"(?=$|[\s\"',;:|<>?*().,;!`«»「」『』【】（）“”„‘’])"
)
_EXT_PATTERN = rf"(?:{_EXT_WORD}|(?:{_NO_EXT_WORD}[ \t]+){{1,5}}(?!{_KV_KEY_AHEAD}){_EXT_WORD})"
_TAIL_STATUS = (
    r"(?-i:could|would|should|must|cannot|contains?|access|permission|denied|locked|corrupt"
    r"|заблокирован[аоы]?|поврежд[её]н[аоы]?|доступ[а-я]*)\b"
)
_TAIL_WORD = (
    rf"(?!{_STOPWORD_NOT_TITLE})(?!{_TAIL_STATUS})(?!{_NEXT_PATH_OR_FLAG})(?!{_KV_KEY_AHEAD})"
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
    r"|PUBLIC|PROGRAMDATA|PROGRAMFILES(?:\(X86\))?|COMMONPROGRAMFILES(?:\(X86\))?"
    r"|ALLUSERSPROFILE|SYSTEMDRIVE|SYSTEMROOT|WINDIR"
)
ENV_PII_RE = re.compile(rf"%(?:{_ENV_VAR_PAT})%", re.IGNORECASE)
_TILDE_PATH_CACHE: re.Pattern[str] | None = None
_ENV_PATH_CACHE: re.Pattern[str] | None = None


def scrub_tilde_paths(text: str) -> str:
    """Lazily compile space-aware ~/... and ~\\... path scrubber on first '~' hit."""
    global _TILDE_PATH_CACHE
    if _TILDE_PATH_CACHE is None:
        _TILDE_PATH_CACHE = re.compile(
            r"(?<![A-Za-z0-9_~])~(?:\\\\|[\\/])" + DIR_SEGMENT + r"*" + FINAL_SEGMENT,
            re.IGNORECASE,
        )
    return _TILDE_PATH_CACHE.sub("<path>", text)


def scrub_env_paths(text: str) -> str:
    """Lazily compile space-aware %ENV%\\... path scrubber on first '%' hit."""
    global _ENV_PATH_CACHE
    if _ENV_PATH_CACHE is None:
        _ENV_PATH_CACHE = re.compile(
            rf"%(?:{_ENV_VAR_PAT})%(?:\\\\|[\\/])" + DIR_SEGMENT + r"*" + FINAL_SEGMENT,
            re.IGNORECASE,
        )
    return _ENV_PATH_CACHE.sub("<path>", text)


__all__ = [
    "DIR_SEGMENT", "ENV_PII_RE", "ESCAPED_QUOTED_PATH_DQ_RE", "FINAL_SEGMENT",
    "JSON_ESC_LB", "PATH_PII_RE", "PATH_SEP", "QUOTED_PATH_DQ_RE", "QUOTED_PATH_SQ_RE",
    "scrub_env_paths", "scrub_tilde_paths",
]
