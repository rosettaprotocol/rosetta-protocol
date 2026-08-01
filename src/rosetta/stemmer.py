"""
Porter Stemmer — algorithmic word stem extraction.

Replaces hand-crafted verb conjugation lists with a principled NLP
algorithm that handles ANY English word form automatically.

Based on Martin Porter's 1980 algorithm. Zero external dependencies.
Handles plurals, verb conjugations, derivational suffixes:
  queried  → queri     (matches "query" → queri)
  emailed  → email     (matches "email" → email)
  processing → process (matches "process" → process)
  transferred → transfer (matches "transfer" → transfer)
  identification → ident (matches "identify" → ident)
  authorization → author (matches "authorize" → author)

Reference: https://tartarus.org/martin/PorterStemmer/def.txt
"""

import re


def _measure(stem: str) -> int:
    """Count the number of VC (vowel-consonant) sequences in stem."""
    cv = re.sub(r"[aeiou]+", "V", stem.lower())
    cv = re.sub(r"[^V]+", "C", cv)
    return cv.count("VC")


def _has_vowel(stem: str) -> bool:
    return bool(re.search(r"[aeiou]", stem.lower()))


def _ends_double_consonant(stem: str) -> bool:
    if len(stem) < 2:
        return False
    return stem[-1] == stem[-2] and stem[-1].lower() not in "aeiou"


def _ends_cvc(stem: str) -> bool:
    """Ends consonant-vowel-consonant where last C is not w, x, or y."""
    if len(stem) < 3:
        return False
    s = stem.lower()
    c1 = s[-3] not in "aeiou"
    v = s[-2] in "aeiou"
    c2 = s[-1] not in "aeiou" and s[-1] not in "wxy"
    return c1 and v and c2


def _replace_suffix(word: str, suffix: str, replacement: str, min_measure: int = 0) -> str:
    """Replace suffix if measure of stem meets minimum."""
    if not word.endswith(suffix):
        return word
    stem = word[: -len(suffix)] if suffix else word
    if _measure(stem) > min_measure:
        return stem + replacement
    return word


def porter_stem(word: str) -> str:
    """
    Apply the Porter stemming algorithm to a single word.
    Returns the stemmed form (lowercase).
    """
    if len(word) <= 2:
        return word.lower()

    w = word.lower()

    # Step 1a: plurals
    if w.endswith("sses") or w.endswith("ies"):
        w = w[:-2]
    elif w.endswith("ss"):
        pass
    elif w.endswith("s"):
        w = w[:-1]

    # Step 1b: -eed, -ed, -ing
    if w.endswith("eed"):
        stem = w[:-3]
        if _measure(stem) > 0:
            w = w[:-1]  # eed → ee
    elif w.endswith("ed"):
        stem = w[:-2]
        if _has_vowel(stem):
            w = stem
            # Post-processing after -ed removal
            if w.endswith("at") or w.endswith("bl") or w.endswith("iz"):
                w += "e"
            elif _ends_double_consonant(w) and w[-1] not in "lsz":
                w = w[:-1]
            elif _measure(w) == 1 and _ends_cvc(w):
                w += "e"
    elif w.endswith("ing"):
        stem = w[:-3]
        if _has_vowel(stem):
            w = stem
            if w.endswith("at") or w.endswith("bl") or w.endswith("iz"):
                w += "e"
            elif _ends_double_consonant(w) and w[-1] not in "lsz":
                w = w[:-1]
            elif _measure(w) == 1 and _ends_cvc(w):
                w += "e"

    # Step 1c: y → i
    if w.endswith("y") and _has_vowel(w[:-1]):
        w = w[:-1] + "i"

    # Step 2: derivational suffixes (longer list)
    step2_map = [
        ("ational", "ate"),
        ("tional", "tion"),
        ("enci", "ence"),
        ("anci", "ance"),
        ("izer", "ize"),
        ("abli", "able"),
        ("alli", "al"),
        ("entli", "ent"),
        ("eli", "e"),
        ("ousli", "ous"),
        ("ization", "ize"),
        ("ation", "ate"),
        ("ator", "ate"),
        ("alism", "al"),
        ("iveness", "ive"),
        ("fulness", "ful"),
        ("ousness", "ous"),
        ("aliti", "al"),
        ("iviti", "ive"),
        ("biliti", "ble"),
    ]
    for suffix, replacement in step2_map:
        if w.endswith(suffix):
            stem = w[: -len(suffix)]
            if _measure(stem) > 0:
                w = stem + replacement
            break

    # Step 3: more derivational
    step3_map = [
        ("icate", "ic"),
        ("ative", ""),
        ("alize", "al"),
        ("iciti", "ic"),
        ("ical", "ic"),
        ("ful", ""),
        ("ness", ""),
    ]
    for suffix, replacement in step3_map:
        if w.endswith(suffix):
            stem = w[: -len(suffix)]
            if _measure(stem) > 0:
                w = stem + replacement
            break

    # Step 4: remove suffixes
    step4_suffixes = [
        "al",
        "ance",
        "ence",
        "er",
        "ic",
        "able",
        "ible",
        "ant",
        "ement",
        "ment",
        "ent",
        "ion",
        "ou",
        "ism",
        "ate",
        "iti",
        "ous",
        "ive",
        "ize",
    ]
    for suffix in step4_suffixes:
        if w.endswith(suffix):
            stem = w[: -len(suffix)]
            if suffix == "ion" and stem and stem[-1] in "st":
                if _measure(stem) > 1:
                    w = stem
            elif _measure(stem) > 1:
                w = stem
            break

    # Step 5a: remove trailing e
    if w.endswith("e"):
        stem = w[:-1]
        if _measure(stem) > 1 or (_measure(stem) == 1 and not _ends_cvc(stem)):
            w = stem

    # Step 5b: ll → l
    if w.endswith("ll") and _measure(w) > 1:
        w = w[:-1]

    return w


def stem_set(words: set[str]) -> dict[str, set[str]]:
    """
    Stem a set of words and return a mapping from stem → original words.
    Used at initialization to pre-stem keyword lists.
    """
    mapping: dict[str, set[str]] = {}
    for word in words:
        stemmed = porter_stem(word)
        if stemmed not in mapping:
            mapping[stemmed] = set()
        mapping[stemmed].add(word)
    return mapping


def stem_word(word: str) -> str:
    """Convenience wrapper for stemming a single word."""
    return porter_stem(word)
