from pathlib import Path
import pandas as pd

folder = Path(__file__).resolve().parent
source = folder / "cybersecurity_attacks.csv"

df = pd.read_csv(source)
df.columns = df.columns.str.strip()

mask = (
    df["Traffic Type"]
    .astype("string")
    .str.strip()
    .str.upper()
    .eq("DNS")
    .fillna(False)
)

dns = df.loc[mask].drop_duplicates()
output = folder / "dns_dataset.csv"
dns.to_csv(output, index=False)

print(f"Original rows: {len(df):,}")
print(f"DNS rows saved: {len(dns):,}")
print(f"Output: {output}")
