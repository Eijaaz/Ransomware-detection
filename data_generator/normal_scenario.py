import pandas as pd
import numpy as np

# Fix the numbers
np.random.seed(42)

# Generate rows for normal scenario data
data = []
for i in range(5000):
    f_write = np.random.randint(10, 31)  # Normal: 10-30
    f_rename = np.random.randint(0, 6)  # Normal: 0-5
    proc_count = np.random.randint(20, 41)  # Normal: 20-40
    fail_login = np.random.randint(0, 3)  # Normal: 0-2
    out_conn = np.random.randint(5, 19)  # Normal: 5-18
    smb_conn = np.random.randint(4, 16)  # Normal: 4-15
    flag = 0
    label = "normal"

    data.append([f_write, f_rename, proc_count, fail_login, out_conn, smb_conn, flag, label])

# Creates DataFrame
columns = ['file_write_rate', 'file_rename_count', 'process_count',
           'failed_login_count', 'outbound_conn_count', 'smb_conn_count',
           'unusual_proc_flag', 'label']

df_normal = pd.DataFrame(data, columns=columns)

# Save to the shared data folder at the project root (one level up from this script)
df_normal.to_csv('../data/normal_traffic.csv', index=False)

print("normal_traffic.csv is now in the data folder")