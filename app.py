import time
from datetime import datetime
import requests
import streamlit as st

st.set_page_config(
    page_title="URL Search String Monitor",
    page_icon="🔍",
    layout="centered"
)

st.title("🔍 URL Search String Monitor")
st.markdown("Monitor any public web page for specific text and receive instant alerts.")

st.sidebar.header("⚙️ Configuration")
url = st.sidebar.text_input("Target URL", "https://example.com")
search_string = st.sidebar.text_input("Search String to Find", "Coming Soon")

interval_label = st.sidebar.selectbox(
    "Check Interval",
    ["Every 1 minute", "Every 5 minutes", "Every 10 minutes", "Every 15 minutes", "Every 30 minutes", "Every 1 hour"]
)

interval_mapping = {
    "Every 1 minute": 60,
    "Every 5 minutes": 300,
    "Every 10 minutes": 600,
    "Every 15 minutes": 900,
    "Every 30 minutes": 1800,
    "Every 1 hour": 3600
}
interval_seconds = interval_mapping[interval_label]

st.sidebar.subheader("🚨 Alert Settings (Optional)")
enable_discord = st.sidebar.checkbox("Enable Discord Webhook Alert")
discord_webhook_url = st.sidebar.text_input("Discord Webhook URL", type="password") if enable_discord else ""

def send_discord_alert(webhook_url, message):
    try:
        payload = {"content": message}
        requests.post(webhook_url, json=payload, timeout=10)
    except Exception as e:
        print(f"Failed to send Discord alert: {e}")

def check_target(target_url, target_string):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        response = requests.get(target_url, timeout=15)
        response.raise_for_status()
        
        if target_string in response.text:
            return True, f"[{timestamp}] FOUND: '{target_string}' is present!"
        else:
            return False, f"[{timestamp}] NOT FOUND: '{target_string}' is currently absent."
            
    except requests.exceptions.RequestException as e:
        return False, f"[{timestamp}] ERROR: Could not reach target. Details: {e}"

st.markdown("### 📊 Monitor Dashboard")
col1, col2 = st.columns(2)

with col1:
    start_button = st.button("▶️ Start Monitoring", use_container_width=True)
with col2:
    stop_button = st.button("⏹️ Stop Monitoring", use_container_width=True)

status_box = st.empty()
log_container = st.container()

if "monitoring" not in st.session_state:
    st.session_state.monitoring = False

if start_button:
    st.session_state.monitoring = True

if stop_button:
    st.session_state.monitoring = False
    status_box.warning("Monitoring stopped by user.")

if st.session_state.monitoring:
    status_box.success(f"Monitoring active! Checking every {interval_label.lower()}.")
    
    while st.session_state.monitoring:
        found, log_message = check_target(url, search_string)
        
        with log_container:
            if found:
                st.error(log_message)
                if enable_discord and discord_webhook_url:
                    send_discord_alert(discord_webhook_url, f"🚨 Alert! Search string found on {url}")
            else:
                st.info(log_message)
        
        elapsed = 0
        while elapsed < interval_seconds and st.session_state.monitoring:
            time.sleep(1)
            elapsed += 1
