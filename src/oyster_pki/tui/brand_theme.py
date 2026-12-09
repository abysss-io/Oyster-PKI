from __future__ import annotations

from textual.theme import Theme

from oyster_pki import brand

OYSTER_DARK = Theme(
    name="oyster",
    primary=brand.NACRE,
    secondary=brand.GLOW,
    accent=brand.NACRE_LIGHT,
    warning=brand.AMBER,
    error=brand.CORAL,
    success=brand.KELP,
    foreground=brand.PEARL,
    background=brand.ABYSS,
    surface=brand.DEEP,
    panel=brand.TRENCH,
    dark=True,
)
OYSTER_LIGHT = Theme(
    name="oyster-light",
    primary=brand.VIOLET,
    secondary=brand.TIDE,
    accent=brand.VIOLET_DARK,
    warning=brand.AMBER_DARK,
    error=brand.CORAL_DARK,
    success=brand.KELP_DARK,
    foreground=brand.NIGHT,
    background=brand.SAND,
    surface=brand.SHELL,
    panel=brand.SHELL_ALT,
    dark=False,
)
THEMES = (OYSTER_DARK, OYSTER_LIGHT)
