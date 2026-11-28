"""Consistent presentation, without interpreting alert severity."""
import plotly.graph_objects as go
import streamlit as st

TEAL = '#36D5BB'
BLUE = '#76A9FA'


def theme():
    st.markdown("""
    <style>
    h1 {font-size:2rem !important; letter-spacing:-.025em}
    h2 {font-size:1.35rem !important; letter-spacing:-.015em}
    h3 {font-size:1.1rem !important}
    </style>""", unsafe_allow_html=True)


def issues(values):
    if not values:
        return
    errors = sum(issue.level == 'error' for issue in values)
    st.warning(f"Dữ liệu · {errors} lỗi · {len(values) - errors} lưu ý")
    with st.expander('Chi tiết kiểm tra dữ liệu', expanded=bool(errors)):
        for issue in values:
            st.write(f"{issue.level.upper()} · {issue.scope} · {issue.message}")


def chart(figure, key):
    figure.update_layout(template='plotly_dark', paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)', font=dict(family='Segoe UI, sans-serif', color='#C6D3E2'),
        margin=dict(l=12, r=12, t=20, b=12), legend_title_text='')
    st.plotly_chart(figure, width='stretch', key=key, config={'displaylogo': False})


def confusion(result):
    return go.Figure(go.Heatmap(
        z=[[result['TN'], result['FP']], [result['FN'], result['TP']]],
        x=['Không alert', 'Có alert'], y=['Ground truth negative', 'Ground truth positive'],
        text=[['TN', 'FP'], ['FN', 'TP']], texttemplate='%{text}<br>%{z}',
        colorscale=[[0, '#142332'], [1, TEAL]], showscale=False,
        hovertemplate='%{y}<br>Quan sát %{x}<br>Số case %{z}<extra></extra>')).update_layout(height=310)
