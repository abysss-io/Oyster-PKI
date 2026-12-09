from __future__ import annotations

from dataclasses import dataclass

from oyster_pki import brand

SPACE_XS = 4
SPACE_S = 8
SPACE_M = 12
SPACE_L = 16
SPACE_XL = 24
SPACE_XXL = 32
RADIUS = 8
RADIUS_L = 12
FONT_CAPTION = 12
FONT_BODY = 14
FONT_HEADING = 16
FONT_TITLE = 24
FONT_STAT = 32
MONO_FAMILIES = ["JetBrains Mono", "Cascadia Mono", "Consolas", "DejaVu Sans Mono", "monospace"]


@dataclass(frozen=True)
class Tokens:
    name: str
    bg: str
    surface: str
    surface_alt: str
    raised: str
    border: str
    text: str
    muted: str
    accent: str
    accent_hover: str
    accent_pressed: str
    on_accent: str
    danger: str
    warning: str
    success: str
    focus: str
    selection: str


DARK = Tokens(
    name="Dark",
    bg=brand.ABYSS,
    surface=brand.DEEP,
    surface_alt=brand.TRENCH,
    raised=brand.REEF_DARK,
    border=brand.CURRENT,
    text=brand.PEARL,
    muted=brand.MIST,
    accent=brand.NACRE,
    accent_hover=brand.NACRE_LIGHT,
    accent_pressed=brand.NACRE_DEEP,
    on_accent=brand.INK,
    danger=brand.CORAL,
    warning=brand.AMBER,
    success=brand.KELP,
    focus=brand.GLOW,
    selection=brand.SEAGLASS,
)
LIGHT = Tokens(
    name="Light",
    bg=brand.SAND,
    surface=brand.SHELL,
    surface_alt=brand.SHELL_ALT,
    raised=brand.SHELL_RAISED,
    border=brand.REEF,
    text=brand.NIGHT,
    muted=brand.SLATE,
    accent=brand.VIOLET,
    accent_hover=brand.VIOLET_DARK,
    accent_pressed=brand.VIOLET_DEEPER,
    on_accent=brand.SHELL,
    danger=brand.CORAL_DARK,
    warning=brand.AMBER_DARK,
    success=brand.KELP_DARK,
    focus=brand.TIDE,
    selection=brand.LILAC,
)


NORD = Tokens(name="Nord", **brand.NORD)
SOLARIZED_LIGHT = Tokens(name="Solarized Light", **brand.SOLARIZED_LIGHT)
DRACULA = Tokens(name="Dracula", **brand.DRACULA)
HIGH_CONTRAST = Tokens(name="High contrast", **brand.HIGH_CONTRAST)
THEMES: dict[str, Tokens] = {
    t.name: t for t in (LIGHT, DARK, SOLARIZED_LIGHT, NORD, DRACULA, HIGH_CONTRAST)
}
DEFAULT_THEME = LIGHT.name


def alpha(color: str, opacity: float) -> str:
    red, green, blue = (int(color[i : i + 2], 16) for i in (1, 3, 5))
    return f"rgba({red}, {green}, {blue}, {opacity})"
