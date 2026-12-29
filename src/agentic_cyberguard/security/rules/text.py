"""Text normalisation shared by the rules."""

import re
import unicodedata


def plain(text: str) -> str:
    """Undo look-alike characters and invisible ones, which are used to hide instructions."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(char for char in text if unicodedata.category(char) != "Cf")


def words_of(text: str) -> str:
    """' fw edge 01 ' for 'FW-Edge_01', so that punctuation cannot hide a name."""
    return f" {' '.join(re.findall(r'[^\W_]+', plain(text).lower()))} "
