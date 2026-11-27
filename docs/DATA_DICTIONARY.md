# Data dictionary

## Raw connection features

| Group | Features |
| --- | --- |
| Volume | duration, src_bytes, dst_bytes |
| Connection | land, wrong_fragment, urgent, hot, num_failed_logins, logged_in, num_compromised, root_shell, su_attempted, num_root, num_file_creations, num_shells, num_access_files, num_outbound_cmds, is_host_login, is_guest_login |
| Rate | count, srv_count, serror_rate, srv_serror_rate, rerror_rate, srv_rerror_rate, same_srv_rate, diff_srv_rate, srv_diff_host_rate |
| Host | dst_host_count, dst_host_srv_count, dst_host_same_srv_rate, dst_host_diff_srv_rate, dst_host_same_src_port_rate, dst_host_srv_diff_host_rate, dst_host_serror_rate, dst_host_srv_serror_rate, dst_host_rerror_rate, dst_host_srv_rerror_rate |
| Categorical | protocol_type, service, flag |

## Derived features

| Column | Description |
| --- | --- |
| total_bytes | src_bytes + dst_bytes |
| byte_ratio | src_bytes / (dst_bytes + 1) |
| log_src_bytes | log1p(src_bytes) |
| log_dst_bytes | log1p(dst_bytes) |
| error_rate | serror_rate + rerror_rate |
| srv_error_rate | srv_serror_rate + srv_rerror_rate |
| host_error_rate | dst_host_serror_rate + dst_host_rerror_rate |
| same_srv_ratio | same_srv_rate / (count + 1) |
| host_srv_ratio | dst_host_srv_count / (dst_host_count + 1) |
| connection_intensity | count / (duration + 1) |
| bytes_per_second | total_bytes / (duration + 1) |
| privilege_score | root_shell + su_attempted + num_root + num_compromised |
| file_activity | num_file_creations + num_access_files + num_shells |
| failed_login_ratio | num_failed_logins / (num_failed_logins + logged_in + 1) |

## Audit columns

| Column | Description |
| --- | --- |
| attack | 0 for Normal, 1 for any attack |
| attack_category | Normal, DoS, Probe, R2L or U2R |
| attack_type | Raw NSL-KDD label |
| unseen_attack | Normal, Known or Novel on the official test split |
| risk_band | Connection-count band |
| traffic_band | Total-byte band |
