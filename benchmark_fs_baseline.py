import time
import csv
import statistics
from sm9 import CryptSM9_Encryption


def measure_ms(fn):
    start = time.perf_counter()
    result = fn()
    end = time.perf_counter()
    return (end - start) * 1000, result


def move_to_time(sm9, target_t):
    for t in range(target_t):
        sm9.update(t)


def run_baseline_benchmark(iterations=200, target_t=9):
    sm9 = CryptSM9_Encryption()
    sm9.generate_key()
    sm9.setup_forward_secure(max_depth=3)

    # 选非根节点，避免 t=0 时 C2 为零元的特殊情况
    move_to_time(sm9, target_t)

    print("=" * 70)
    print("FS-SM9 原始密钥封装层基线测试")
    print(f"测试时间段 t = {target_t}")
    print("=" * 70)

    rows = []

    for i in range(iterations):
        # 加密端封装
        enc_ms, enc_result = measure_ms(lambda: sm9.fs_encapsulate(t=target_t, L=32))
        K, C = enc_result

        # 解密端解封装
        dec_ms, K_dec = measure_ms(lambda: sm9.fs_decapsulate(t=target_t, C=C, L=32))

        if K != K_dec:
            raise Exception(f"第 {i + 1} 次测试失败：K != K_dec")

        rows.append({
            "iteration": i + 1,
            "fs_encapsulate_ms": enc_ms,
            "fs_decapsulate_ms": dec_ms
        })

    avg_enc = statistics.mean(r["fs_encapsulate_ms"] for r in rows)
    avg_dec = statistics.mean(r["fs_decapsulate_ms"] for r in rows)
    min_enc = min(r["fs_encapsulate_ms"] for r in rows)
    min_dec = min(r["fs_decapsulate_ms"] for r in rows)
    max_enc = max(r["fs_encapsulate_ms"] for r in rows)
    max_dec = max(r["fs_decapsulate_ms"] for r in rows)

    print(f"FS-SM9 封装平均耗时   : {avg_enc:.4f} ms")
    print(f"FS-SM9 解封装平均耗时 : {avg_dec:.4f} ms")
    print(f"封装耗时范围           : {min_enc:.4f} ~ {max_enc:.4f} ms")
    print(f"解封装耗时范围         : {min_dec:.4f} ~ {max_dec:.4f} ms")

    csv_name = "fs_sm9_baseline_results.csv"
    with open(csv_name, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["iteration", "fs_encapsulate_ms", "fs_decapsulate_ms"]
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"基线测试结果已导出：{csv_name}")


if __name__ == "__main__":
    run_baseline_benchmark(iterations=200, target_t=9)