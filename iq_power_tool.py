# iq_power_tool.py
import io
import math
import re
from typing import List, Dict

import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt

try:
    from scapy.all import PcapReader
    SCAPY_INSTALLED = True
except ImportError:
    SCAPY_INSTALLED = False

# ---------------------------
# 1. Utility Functions
# ---------------------------

def parse_iq_text(text: str, default_exp: int = 10) -> List[Dict[str, float]]:
    samples = []
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    current_exponent = default_exp
    current_i = None

    for line in lines:
        exp_match = re.search(r'Exponent\s*=\s*(-?\d+)', line, re.IGNORECASE)
        if exp_match:
            current_exponent = int(exp_match.group(1))
            continue
        if line.lower().startswith("isample"):
            parts = line.split(":")
            if len(parts) >= 2:
                try: current_i = float(parts[1].split()[0])
                except ValueError: current_i = None
            continue
        if line.lower().startswith("qsample"):
            parts = line.split(":")
            if len(parts) >= 2:
                try: q_val = float(parts[1].split()[0])
                except ValueError: continue
                if current_i is not None:
                    samples.append({"I": current_i, "Q": q_val, "Exponent": current_exponent})
                    current_i = None
            continue
        raw_vals = line.replace(",", " ").split()
        if len(raw_vals) == 2:
            try:
                samples.append({"I": float(raw_vals[0]), "Q": float(raw_vals[1]), "Exponent": current_exponent})
            except ValueError:
                continue
    return samples

def unpack_9bit_signed(val: int) -> int:
    if val & (1 << 8):
        return val - (1 << 9)
    return val

def parse_oran_pcap(pcap_file, target_frame, target_subframe, target_slot, target_symbol, dl_only=True):
    samples = []
    debug = {
        "Total Packets Checked": 0,
        "eCPRI Headers Found": 0,
        "Passed Resource Filters": 0,
        "Total PRBs Parsed": 0,
        "Parsing Errors": 0
    }
    
    pcap_file.seek(0)
    with open("temp.pcap", "wb") as f:
        f.write(pcap_file.read())
        
    if not SCAPY_INSTALLED:
        return samples, debug

    with PcapReader("temp.pcap") as pcap_reader:
        for pkt in pcap_reader:
            debug["Total Packets Checked"] += 1
            try:
                raw_bytes = bytes(pkt)
                if len(raw_bytes) < 60:
                    continue

                ecpri_start = -1
                for i in range(12, min(64, len(raw_bytes) - 44)):
                    if raw_bytes[i] == 0x10 and raw_bytes[i+1] == 0x00:
                        payload_version = (raw_bytes[i+8] >> 4) & 0x07
                        if payload_version == 1:
                            ecpri_start = i
                            break
                
                if ecpri_start == -1:
                    continue
                    
                debug["eCPRI Headers Found"] += 1

                ra_hdr = raw_bytes[ecpri_start+8 : ecpri_start+12]
                data_direction = (ra_hdr[0] >> 7) & 0x01
                
                if dl_only and data_direction != 1:
                    continue

                frame_id = ra_hdr[1]
                subframe_id = (ra_hdr[2] >> 4) & 0x0F
                slot_id = ((ra_hdr[2] & 0x0F) << 2) | ((ra_hdr[3] >> 6) & 0x03)
                symbol_id = ra_hdr[3] & 0x3F

                if target_frame != -1 and frame_id != target_frame: continue
                if target_subframe != -1 and subframe_id != target_subframe: continue
                if target_slot != -1 and slot_id != target_slot: continue
                if target_symbol != -1 and symbol_id != target_symbol: continue

                debug["Passed Resource Filters"] += 1

                offset = ecpri_start + 16
                prbs_in_this_pkt = 0
                
                while offset < len(raw_bytes) - 27:
                    exponent = raw_bytes[offset] & 0x0F
                    if exponent > 15:
                        break 
                        
                    offset += 1
                    prb_data = raw_bytes[offset : offset+27]
                    
                    if len(prb_data) < 27:
                        break
                        
                    bit_string = int.from_bytes(prb_data, byteorder='big')
                    for i in range(12):
                        shift_i = 216 - (i * 18) - 9
                        shift_q = 216 - (i * 18) - 18
                        
                        i_val_raw = (bit_string >> shift_i) & 0x1FF
                        q_val_raw = (bit_string >> shift_q) & 0x1FF
                        
                        i_val = unpack_9bit_signed(i_val_raw)
                        q_val = unpack_9bit_signed(q_val_raw)
                        
                        samples.append({"I": float(i_val), "Q": float(q_val), "Exponent": exponent})
                        
                    offset += 27
                    prbs_in_this_pkt += 1
                    
                debug["Total PRBs Parsed"] += prbs_in_this_pkt

            except Exception as e:
                debug["Parsing Errors"] += 1
                continue

    return samples, debug

def compute_linear_power(samples: List[Dict[str, float]], apply_exp: bool, exp_shift: int) -> List[float]:
    powers = []
    for s in samples:
        i_val = s["I"]
        q_val = s["Q"]
        exp = s["Exponent"]
        if apply_exp:
            multiplier = 2 ** (exp - exp_shift)
            i_val *= multiplier
            q_val *= multiplier
        p = i_val * i_val + q_val * q_val
        powers.append(float(p))
    return powers

def compute_dbfs(powers: List[float], fs_power: float) -> List[float]:
    return [float("-inf") if p <= 0 else 10.0 * math.log10(p / fs_power) for p in powers]

def get_fs_power(mantissa_bits: int, exponent_bits: int, fs_offset: int) -> float:
    max_exponent = (1 << exponent_bits) - 1 
    max_amp_bits = (mantissa_bits - 1) + max_exponent
    fs0 = 2 ** (2 * max_amp_bits)  
    return float(fs0 / (2 ** fs_offset))

# ---------------------------
# 2. Streamlit UI
# ---------------------------

def main():
    st.set_page_config(page_title="O-RAN IQ Power Analyzer", layout="wide")
    st.title("O-RAN IQ Power Analyzer (PCAP & Text Support) -- RL1 PD US EngSupport & PoC")

    if not SCAPY_INSTALLED:
        st.warning("⚠️ `scapy` library is not installed. PCAP parsing feature will be disabled. Run `pip install scapy` on your server.")

    st.header("1. Data Input & Filtering")
    
    input_method = st.radio("Choose Input Method:", ["PCAP File Upload", "Text Parsing (Log)"], horizontal=True)

    samples = []
    
    if input_method == "PCAP File Upload":
        st.info("Extracts BFP Mantissa/Exponent directly from eCPRI/O-RAN U-Plane packets.")
        col_file, col_filters = st.columns([1, 2])
        
        with col_file:
            uploaded_pcap = st.file_uploader("Upload .pcap or .pcapng", type=["pcap", "pcapng"])
        
        with col_filters:
            st.markdown("**O-RAN Resource Grid Filters (-1 means 'Any')**")
            f1, f2, f3, f4 = st.columns(4)
            t_frame = f1.number_input("Frame ID", min_value=-1, max_value=255, value=-1, step=1)
            t_subframe = f2.number_input("Subframe ID", min_value=-1, max_value=15, value=-1, step=1)
            t_slot = f3.number_input("Slot ID", min_value=-1, max_value=159, value=-1, step=1)
            t_symbol = f4.number_input("Symbol ID", min_value=-1, max_value=13, value=-1, step=1)
            
            dl_only = st.checkbox("Downlink User-Plane Only (dataDirection == 1)", value=True)
            
    else:
        iq_text = st.text_area("Enter IQ data text directly", height=200, placeholder="udCompHdr (Exponent=10)\niSample: -232\nqSample: 231")

    st.header("2. BFP Parameter & Exponent Settings")
    c1, c2, c3 = st.columns(3)
    with c1:
        mantissa_bits = st.number_input("Mantissa bits", min_value=1, max_value=32, value=9, step=1)
    with c2:
        exponent_bits = st.number_input("Exponent bits", min_value=1, max_value=16, value=4, step=1)
    with c3:
        # Exponent Shift의 기본값을 아예 8로 맞춰두었습니다 (Nokia/Wireshark 기본 동작과 유사하게)
        exp_shift = st.number_input("Exponent Shift (Default: 8)", value=8, step=1)
        
    apply_exp = st.checkbox("Apply Parsed Exponent to Data (Required for PCAP raw mantissas)", value=True)

    if st.button("Calculate & View Results"):
        if input_method == "PCAP File Upload":
            if uploaded_pcap is None:
                st.error("Please upload a PCAP file first.")
                return
            if not SCAPY_INSTALLED:
                st.error("Scapy is required for PCAP parsing.")
                return
            with st.spinner("Parsing PCAP and decoding O-RAN binary data..."):
                samples, debug_info = parse_oran_pcap(uploaded_pcap, t_frame, t_subframe, t_slot, t_symbol, dl_only)
                
                if not samples:
                    st.error("No IQ samples found matching the criteria. Please check the Debug Log below:")
                    st.json(debug_info)
                    return
        else:
            if not iq_text.strip():
                st.error("Text input is empty.")
                return
            samples = parse_iq_text(iq_text)
            if not samples:
                st.warning("No IQ samples found in text.")
                return

        st.success(f"Successfully extracted {len(samples)} IQ samples.")

        powers = compute_linear_power(samples, apply_exp, exp_shift)
        fs0 = get_fs_power(mantissa_bits, exponent_bits, fs_offset=0)
        fs16 = get_fs_power(mantissa_bits, exponent_bits, fs_offset=16)

        dbfs_fs0 = compute_dbfs(powers, fs0)
        dbfs_fs16 = compute_dbfs(powers, fs16)

        def avg(lst: List[float]) -> float:
            vals = [x for x in lst if math.isfinite(x)]
            return sum(vals) / len(vals) if vals else float("nan")

        avg_fs0 = avg(dbfs_fs0)
        avg_fs16 = avg(dbfs_fs16)

        # ---------------------------
        # Result Tables
        # ---------------------------
        st.header("3. Result Tables")

        df_data = []
        for idx, s in enumerate(samples):
            i_orig, q_orig, exp = s["I"], s["Q"], s["Exponent"]
            if apply_exp:
                multiplier = 2 ** (exp - exp_shift)
                i_used, q_used = i_orig * multiplier, q_orig * multiplier
            else:
                i_used, q_used = i_orig, q_orig
                
            df_data.append({
                "Sample": idx, "Parsed_Exp": exp,
                "Original_I": i_orig, "Original_Q": q_orig,
                "Applied_I": i_used, "Applied_Q": q_used,
                "Power_linear": powers[idx],
                "dBFS_FSoffset0": dbfs_fs0[idx], "dBFS_FSoffset16": dbfs_fs16[idx],
            })

        st.dataframe(pd.DataFrame(df_data), use_container_width=True)

        avg_df = pd.DataFrame({"FS-offset": ["0", "16"], "FS_power": [fs0, fs16], "Avg_dBFS": [avg_fs0, avg_fs16]})
        st.table(avg_df)

        # ---------------------------
        # Graphs
        # ---------------------------
        st.header("4. Graphs")
        graph_col1, graph_col2 = st.columns(2)
        
        with graph_col1:
            fig1, ax1 = plt.subplots(figsize=(10, 4))
            
            # --- 수정된 부분: FS-offset 0과 16을 모두 그려줍니다 ---
            ax1.plot([d["Sample"] for d in df_data], [d["dBFS_FSoffset0"] for d in df_data], label="FS-offset 0", marker="o", color="steelblue", alpha=0.8)
            ax1.plot([d["Sample"] for d in df_data], [d["dBFS_FSoffset16"] for d in df_data], label="FS-offset 16", marker="x", color="orange", alpha=0.8)
            
            ax1.set_xlabel("Sample Index")
            ax1.set_ylabel("Power [dBFS]")
            ax1.set_title("IQ Power [dBFS] per Sample (FS-offset 0 vs 16)")
            ax1.grid(True)
            ax1.legend()
            st.pyplot(fig1)

        with graph_col2:
            fig2, ax2 = plt.subplots(figsize=(6, 4))
            ax2.bar(["0", "16"], [avg_fs0, avg_fs16], color=["steelblue", "orange"])
            ax2.set_xlabel("FS-offset")
            ax2.set_ylabel("Average Power [dBFS]")
            ax2.set_title("Average IQ Power [dBFS] Comparison")
            for i, v in enumerate([avg_fs0, avg_fs16]):
                ax2.text(i, v, f"{v:.2f}", ha="center", va="bottom")
            st.pyplot(fig2)

if __name__ == "__main__":
    main()