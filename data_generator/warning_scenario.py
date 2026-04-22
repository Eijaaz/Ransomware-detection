import pandas as pd
import numpy as np
import random

# Configure seeds for consistent data generation
np.random.seed(42)
random.seed(42)

data = []

# Final rows split between warning and normal
status_pool = (['warning'] * 300) + (['normal'] * 700)
random.shuffle(status_pool)

for i in range(5000):
    # Initial 4000 rows represent standard baseline activity
    if i < 4000:
        status = "normal"
    else:
        # Extract label from shuffled pool for final 1000 rows
        status = status_pool[i - 4000]

    # Parameter settings for normal system behaviour
    if status == "normal":
        f_write = np.random.randint(10, 31)
        f_rename = np.random.randint(0, 6)
        proc_count = np.random.randint(20, 41)
        fail_login = np.random.randint(0, 3)
        out_conn = np.random.randint(5, 19)
        smb_conn = np.random.randint(4, 16)
        label = "normal"

    # Parameter settings for abnormal ransomware behaviour
    else:
        f_write = np.random.randint(45, 61)
        f_rename = np.random.randint(6, 13)
        proc_count = np.random.randint(41, 51)
        fail_login = np.random.randint(4, 7)
        out_conn = np.random.randint(20, 31)
        smb_conn = np.random.randint(16, 26)
        label = "warning"

    # Default unusual process flag
    flag = 0

    # Append row data to list
    data.append([f_write, f_rename, proc_count, fail_login, out_conn, smb_conn, flag, label])

# Define column headers for CSV output
columns = ['file_write_rate', 'file_rename_count', 'process_count',
           'failed_login_count', 'outbound_conn_count', 'smb_conn_count',
           'unusual_proc_flag', 'label']

# Convert to DataFrame and export to the shared data folder at the project root
df_warning = pd.DataFrame(data, columns=columns)
df_warning.to_csv('../data/early_warning.csv', index=False)

# Validation check for precise warning count
actual_warnings = (df_warning.iloc[4000:]['label'] == 'warning').sum()
print(f"early_warning.csv generated successfully.")