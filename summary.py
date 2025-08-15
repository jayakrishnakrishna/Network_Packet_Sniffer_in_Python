import pandas as pd

# Load CSV file (replace with your actual filename)
df = pd.read_csv(r"C:\Users\mural\Videos\Jaya\networking projects\.venv\packet_log.csv")

# If 'Domain' is missing, use Destination IP instead
df['Target'] = df['Domain'].fillna(df['Destination'])

# Group by Target and summarize
summary = df.groupby('Target').agg(
    total_packets=('Target', 'count'),
    total_bytes=('Length', 'sum')
).reset_index()

# Sort by total_bytes (largest first)
summary = summary.sort_values(by='total_bytes', ascending=False)

# Display result
print(summary)

# Save summary to CSV
summary.to_csv("network_summary.csv", index=False)
print("\nSummary saved to network_summary.csv")
