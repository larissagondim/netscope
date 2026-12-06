const chart = document.getElementById("chart");
const frameHeight = 420;

function send(type, fields) {
    window.parent.postMessage({ isStreamlitMessage: true, type, ...fields }, window.location.origin);
}

async function toggleFullscreen() {
    try {
        if (document.fullscreenElement === chart) {
            await document.exitFullscreen();
        } else {
            await chart.requestFullscreen();
        }
    } catch (error) {
        console.error("NetScope: fullscreen is unavailable", error);
    }
}

const config = {
    displaylogo: false,
    responsive: true,
    modeBarButtonsToAdd: [{
        name: "Alternar tela cheia",
        icon: {
            width: 24,
            height: 24,
            path: "M3 9V3h6v2H5v4zm12-6h6v6h-2V5h-4zm6 12v6h-6v-2h4v-4zm-12 6H3v-6h2v4h4z",
        },
        click: toggleFullscreen,
    }],
};

let rendering = Promise.resolve();
window.addEventListener("message", (event) => {
    if (event.source !== window.parent || event.origin !== window.location.origin ||
        event.data?.type !== "streamlit:render") {
        return;
    }
    const figure = event.data.args.figure;
    rendering = rendering.then(() => {
        const { data, layout } = JSON.parse(figure);
        return Plotly.react(chart, data, layout, config);
    }).catch((error) => {
        console.error("NetScope: failed to update chart", error);
    });
});

new ResizeObserver(() => {
    if (chart._fullLayout && chart.clientWidth && chart.clientHeight) {
        Plotly.Plots.resize(chart);
    }
}).observe(chart);

send("streamlit:componentReady", { apiVersion: 1 });
send("streamlit:setFrameHeight", { height: frameHeight });
