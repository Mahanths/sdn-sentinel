import pandas as pd

df_benign = pd.read_csv("runtime_dataset/csv/benign_session.csv", usecols=["TrafficLabel", "AttackType"])
print("Historical Benign - TrafficLabel counts:")
print(df_benign["TrafficLabel"].value_counts())
print(df_benign["AttackType"].value_counts())

df_attack = pd.read_csv("runtime_dataset/csv/attack_session.csv", usecols=["TrafficLabel", "AttackType"])
print("\nHistorical Attack - TrafficLabel counts:")
print(df_attack["TrafficLabel"].value_counts())
print(df_attack["AttackType"].value_counts())
