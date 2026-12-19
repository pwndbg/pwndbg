from __future__ import annotations

from ..buildsystem import bins
from ..buildsystem import host_specs


def test_select_one_output_when_variants_share_a_source() -> None:
    (native,) = host_specs(only=bins.reference_binary.name)
    (pie,) = host_specs(only=bins.reference_bin_pie.name)

    assert native.source == pie.source
    assert native.path == bins.reference_binary.name
    assert pie.path == bins.reference_bin_pie.name
    assert "-fpie" in pie.steps[0].argv


def test_single_output_uses_custom_recipe_over_default() -> None:
    # crash_simple has a default C recipe, but must be built without the C runtime.
    (spec,) = host_specs(only=bins.crash_simple.name)

    assert spec.path == bins.crash_simple.name
    assert "-nostdlib" in spec.steps[0].argv
