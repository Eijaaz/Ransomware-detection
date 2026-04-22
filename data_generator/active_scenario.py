import pandas as pd
import numpy as np
import random

# Configure seeds for consistent data generation
np.random.seed(42)
random.seed(42)

data = []

# rows split between warning and normal
phase2_pool = (['warning'] * 300) + (['normal'] * 700)
random.shuffle(phase2_pool)

for i in range(5000):
    # Phase 1: Rows 0-3499 represent standard baseline activity
    if i < 3500:
        status = "normal"

    # Rows 3500-4499 represent the early warning stage
    elif i < 4500:
        status = phase2_pool[i - 3500]

    # Rows 4500-4999 represent heavy ransomware attack
    else:
        status = "active_attack"

    # Parameter settings for normal system behaviour
    if status == "normal":
        f_write = np.random.randint(10, 31)
        f_rename = np.random.randint(0, 6)
        proc_count = np.random.randint(20, 41)
        fail_login = np.random.randint(0, 3)
        out_conn = np.random.randint(5, 19)
        smb_conn = np.random.randint(4, 16)
        flag = 0

    # Parameter settings for abnormal ransomware behaviour
    elif status == "warning":
        f_write = np.random.randint(45, 61)
        f_rename = np.random.randint(6, 13)
        proc_count = np.random.randint(41, 51)
        fail_login = np.random.randint(4, 7)
        out_conn = np.random.randint(20, 31)
        smb_conn = np.random.randint(16, 26)
        flag = 0

    # Parameter settings for critical attack stage
    else:
        f_write = np.random.randint(70, 101)
        f_rename = np.random.randint(15, 31)
        proc_count = np.random.randint(55, 71)
        fail_login = np.random.randint(8, 16)
        out_conn = np.random.randint(30, 51)
        smb_conn = np.random.randint(25, 41)
        flag = 1

    # Append row data to list
    data.append([f_write, f_rename, proc_count, fail_login, out_conn, smb_conn, flag, status])

# Define column headers for CSV output
columns = ['file_write_rate', 'file_rename_count', 'process_count',
           'failed_login_count', 'outbound_conn_count', 'smb_conn_count',
           'unusual_proc_flag', 'label']

# Convert to DataFrame and export to the shared data folder at the project root
df_active = pd.DataFrame(data, columns=columns)
df_active.to_csv('../data/active_attack.csv', index=False)

print("active_attack.csv generated successfully.")