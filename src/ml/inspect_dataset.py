import pandas as pd


DATASET = "data/processed/network_flows.csv"


def main():
    df = pd.read_csv(DATASET)

    print("\n=== DATASET SHAPE ===")
    print(f"Rows: {df.shape[0]}")
    print(f"Columns: {df.shape[1]}")

    print("\n=== COLUMNS ===")
    print(df.columns.tolist())

    print("\n=== FIRST 5 FLOWS ===")
    print(df.head())

    print("\n=== DATA TYPES ===")
    print(df.dtypes)

    print("\n=== MISSING VALUES ===")
    print(df.isnull().sum())

    print("\n=== NUMERIC SUMMARY ===")
    print(
        df[
            [
                "packet_count",
                "byte_count",
                "duration",
                "packets_per_second",
                "bytes_per_second",
            ]
        ].describe()
    )


if __name__ == "__main__":
    main()