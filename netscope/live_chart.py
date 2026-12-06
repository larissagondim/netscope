"""Persistent Plotly view for periodically refreshed capture data."""
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

import streamlit as st
from plotly.graph_objects import Figure
from plotly.offline import get_plotlyjs
from streamlit.components.v1 import declare_component

ASSETS = Path(__file__).resolve().parents[1] / "assets" / "live_chart"


@st.cache_resource
def _component_assets() -> TemporaryDirectory:
    # Serve the JS bundled with the installed Plotly package, even offline.
    directory = TemporaryDirectory(prefix="netscope-plotly-")
    path = Path(directory.name)
    for name in ("index.html", "chart.js"):
        copyfile(ASSETS / name, path / name)
    (path / "plotly.min.js").write_text(get_plotlyjs(), encoding="utf-8")
    return directory


def render(figure: Figure, *, key: str) -> None:
    figure.update_layout(template="plotly_white", autosize=True, uirevision=key)
    figure.update_xaxes(autorange=True)
    figure.update_yaxes(autorange=True)
    for trace in figure.data:
        trace.uid = trace.name

    component = declare_component("live_plotly", path=_component_assets().name)
    # The stable key updates the existing iframe when the figure changes.
    component(figure=figure.to_json(remove_uids=False), key=key)
