import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


DATASET = "data/processed/network_flows.csv"
OUTPUT = "data/processed/detection_results.csv"


def is_private_ip(ip):
    parts = ip.split(".")

    if len(parts) != 4:
        return 0

    first = int(parts[0])
    second = int(parts[1])

    if first == 10:
        return 1

    if first == 172 and 16 <= second <= 31:
        return 1

    if first == 192 and second == 168:
        return 1

    return 0


def build_features(df):
    features = pd.DataFrame(index=df.index)

    # Basic traffic features
    features["src_port"] = df["src_port"]
    features["dst_port"] = df["dst_port"]
    features["packet_count"] = df["packet_count"]
    features["byte_count"] = df["byte_count"]
    features["duration"] = df["duration"]
    features["packets_per_second"] = df["packets_per_second"]
    features["bytes_per_second"] = df["bytes_per_second"]

    # Average packet size
    features["avg_packet_size"] = (
        df["byte_count"] /
        df["packet_count"].replace(0, 1)
    )

    # Network direction
    features["src_private"] = df["src_ip"].apply(is_private_ip)
    features["dst_private"] = df["dst_ip"].apply(is_private_ip)

    # Protocol indicators
    features["is_tcp"] = (df["protocol"] == "TCP").astype(int)
    features["is_udp"] = (df["protocol"] == "UDP").astype(int)

    # Common destination ports
    common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3389]

    features["common_dst_port"] = (
        df["dst_port"].isin(common_ports).astype(int)
    )

    # TCP flag features
    flags = df["tcp_flags"].fillna("")

    features["syn_count"] = flags.apply(
        lambda x: x.split(",").count("S")
    )

    features["rst_count"] = flags.apply(
        lambda x: x.split(",").count("R")
    )

    features["fin_count"] = flags.apply(
        lambda x: x.split(",").count("F")
    )

    return features


def main():
    print("[*] Loading dataset...")

    df = pd.read_csv(DATASET)

    print(f"[*] Loaded {len(df)} network flows")

    # Build ML features
    X = build_features(df)

    print(f"[*] Generated {X.shape[1]} features")

    print("\n=== FEATURES ===")
    print(X.head().to_string(index=False))

    # Handle invalid values
    X = X.replace(
        [float("inf"), -float("inf")],
        0
    )

    X = X.fillna(0)

    # Scale features
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    # Isolation Forest
    model = IsolationForest(
        n_estimators=300,
        contamination="auto",
        random_state=42
    )

    predictions = model.fit_predict(X_scaled)

    # Add results
    df["anomaly"] = predictions

    df["status"] = df["anomaly"].map({
        1: "NORMAL",
        -1: "ANOMALY"
    })

    # Isolation Forest decision score
    df["anomaly_score"] = model.decision_function(X_scaled)

    # Sort most suspicious first
    results = df.sort_values(
        "anomaly_score"
    )

    print("\n=== TOP SUSPICIOUS FLOWS ===")

    print(
        results[
            [
                "src_ip",
                "dst_ip",
                "src_port",
                "dst_port",
                "protocol",
                "packet_count",
                "byte_count",
                "anomaly_score",
                "status"
            ]
        ].head(15).to_string(index=False)
    )

    normal_count = (
        df["status"] == "NORMAL"
    ).sum()

    anomaly_count = (
        df["status"] == "ANOMALY"
    ).sum()

    print("\n=== SUMMARY ===")
    print(f"Total flows:   {len(df)}")
    print(f"Normal flows:  {normal_count}")
    print(f"Anomalies:     {anomaly_count}")

    df.to_csv(
        OUTPUT,
        index=False
    )

    print(f"\n[*] Results saved to: {OUTPUT}")


if __name__ == "__main__":
    main()