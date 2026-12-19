import streamlit as st

# Local ATT&CK references. Never send capture metadata to external services.
ATTACK_RULES = {
    "Possible TCP port scan": {
        "ID": "T1046",
        "Technique": "Network Service Discovery",
        "Tactic": "Discovery",
        "Reference": "https://attack.mitre.org/techniques/T1046/",
        "Reason": "TCP SYN attempts across multiple ports can indicate service discovery.",
        "Review": "Check the source against authorized scanners and scheduled inventory jobs. "
        "Review destination ports and responses in PCAP Explorer.",
    },
    "Possible DNS Tunneling": {
        "ID": "T1071.004",
        "Technique": "Application Layer Protocol: DNS",
        "Tactic": "Command and Control",
        "Reference": "https://attack.mitre.org/techniques/T1071/004/",
        "Reason": "Repeated high-entropy labels warrant checking whether DNS carries commands or responses.",
        "Review": "Compare parent domains, query timing and DNS replies with the host's normal activity. "
        "Check endpoint logs for the requesting application before inferring command and control.",
    },
}

ATTACK_GAPS = {
    "High Traffic Volume": "Packet volume alone cannot establish intent. Check the application, destination and service impact.",
    "High DNS Query Volume": "Query volume alone is ambiguous. Check retries, resolver errors and client workload.",
    "Unusually Long DNS Query": "A long name can occur in legitimate services. Check related queries, replies and the requesting process.",
}


def attack_fields(name):
    rule = ATTACK_RULES.get(name, {})
    return {
        "ATT&CK status": "Candidate" if rule else "Unmapped",
        **{
            f"ATT&CK {key}": rule.get(key, "")
            for key in ("ID", "Technique", "Tactic", "Reference")
        },
    }


def attack_filter(frame):
    # Enrich only a presentation copy so incident identifiers stay stable.
    result = frame.copy()
    for key in attack_fields(None):
        values = {name: attack_fields(name)[key] for name in ATTACK_RULES}
        result[key] = frame["Alert"].map(values).fillna(attack_fields(None)[key])
    counts = result["ATT&CK ID"].value_counts()
    options = {"All alerts": None}
    for rule in ATTACK_RULES.values():
        code = rule["ID"]
        if counts.get(code, 0):
            options[f"{code} · {rule['Technique']} ({counts[code]})"] = code
    if counts.get("", 0):
        options[f"Unmapped ({counts['']})"] = ""
    with st.container(border=True):
        st.markdown("#### MITRE ATT&CK · Candidate techniques")
        st.caption(
            f"{len(result) - counts.get('', 0)} of {len(result)} filtered alerts have a "
            "candidate technique. Review the evidence in Alert Investigation."
        )
        selection = st.selectbox("Technique", list(options), key="attack_filter")
    code = options[selection]
    if code is not None:
        result = result.loc[result["ATT&CK ID"] == code].copy()
    first = [
        "Severity",
        "Alert",
        "Source IP",
        "ATT&CK status",
        "ATT&CK ID",
        "ATT&CK Technique",
    ]
    return result[first + [col for col in result if col not in first]]


def show_attack(name):
    rule = ATTACK_RULES.get(name)
    with st.container(border=True):
        st.markdown("#### MITRE ATT&CK")
        if not rule:
            st.markdown("**Unmapped**")
            st.write(ATTACK_GAPS.get(name, "No technique is assigned to this rule."))
            return
        st.caption(f"Candidate technique  ·  {rule['Tactic']}")
        st.markdown(f"**[{rule['ID']} · {rule['Technique']}]({rule['Reference']})**")
        st.write(rule["Reason"])
        st.markdown("**What to verify**")
        st.write(rule["Review"])
