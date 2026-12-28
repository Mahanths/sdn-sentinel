import pandas as pd
df = pd.read_csv("runtime_dataset/csv/attack_session.csv", low_memory=False)

# Look at rows where TrafficLabel is a float vs ATTACK
df_bad = df[df["TrafficLabel"] != "ATTACK"]
df_good = df[df["TrafficLabel"] == "ATTACK"]

print("BAD ROWS:", len(df_bad))
print(df_bad.iloc[0][:20])

print("\nGOOD ROWS:", len(df_good))
if len(df_good) > 0:
    print(df_good.iloc[0][:20])
