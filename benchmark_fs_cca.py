import time
import csv
import copy
import statistics
from sm9 import CryptSM9_Encryption


def tamper_last_byte(hex_str: str) -> str:
    hex_str = hex_str.upper()
    return hex_str[:-2] + ("00" if hex_str[-2:] != "00" else "FF")


def move_to_time(sm9, target_t: int):
    for t in range(target_t):
        sm9.update(t)


def measure_ms(fn):
    start = time.perf_counter()
    ok = False
    try:
        fn()
        ok = True
    except Exception:
        ok = False
    end = time.perf_counter()
    return (end - start) * 1000, ok


def run_benchmark(iterations=100, target_t=9):
    print("=" * 70)
    print("FS-SM9-FO vs FS-SM9-KEM+DEM CCA 扩展性能压测")
    print("=" * 70)

    sm9 = CryptSM9_Encryption()
    sm9.generate_key()
    sm9.setup_forward_secure(max_depth=3)


    # 选择非根节点时间段，避免 t=0 的 C2=0 特殊情况
    move_to_time(sm9, target_t)

    print(f"当前测试时间段 t={target_t}")
    print("说明：该时间段私钥保持不变，模拟同一时间段内处理多个密文。")

    payload_sizes = [16, 64, 128, 256, 512, 1024]
    rows = []

    for size in payload_sizes:
        print(f"\n[载荷长度 {size} bytes / {size * 8} bits] 开始测试")

        msg_hex = "AB" * size

        for i in range(iterations):
            # 先生成合法密文，生成过程不计入解密耗时
            fo_packet = sm9.fs_fo_encrypt(t=target_t, msg_hex=msg_hex)
            kem_packet = sm9.fs_kem_dem_encrypt(t=target_t, msg_hex=msg_hex)

            # 合法 FO 解密耗时
            fo_cost, fo_ok = measure_ms(lambda: sm9.fs_fo_decrypt(fo_packet))
            if not fo_ok:
                raise Exception("FO 合法解密失败")

            # 合法 KEM+DEM 解密耗时
            kem_cost, kem_ok = measure_ms(lambda: sm9.fs_kem_dem_decrypt(kem_packet))
            if not kem_ok:
                raise Exception("KEM+DEM 合法解密失败")

            # 篡改 FO 的 CX，测试 FO 重算头部熔断耗时
            bad_fo = copy.deepcopy(fo_packet)
            bad_fo["CX"] = tamper_last_byte(bad_fo["CX"])

            fo_reject_cost, fo_rejected = measure_ms(lambda: sm9.fs_fo_decrypt(bad_fo))
            if fo_rejected:
                raise Exception("FO 篡改密文未被拦截")

            # 篡改 KEM+DEM 的 CM，测试 MAC 熔断耗时
            bad_kem = copy.deepcopy(kem_packet)
            bad_kem["CM"] = tamper_last_byte(bad_kem["CM"])

            kem_reject_cost, kem_rejected = measure_ms(lambda: sm9.fs_kem_dem_decrypt(bad_kem))
            if kem_rejected:
                raise Exception("KEM+DEM 篡改密文未被拦截")

            rows.append({
                "payload_bytes": size,
                "payload_bits": size * 8,
                "iteration": i + 1,
                "fo_decrypt_ms": fo_cost,
                "kem_dem_decrypt_ms": kem_cost,
                "fo_reject_ms": fo_reject_cost,
                "kem_dem_reject_ms": kem_reject_cost
            })

        subset = [r for r in rows if r["payload_bytes"] == size]

        avg_fo = statistics.mean(r["fo_decrypt_ms"] for r in subset)
        avg_kem = statistics.mean(r["kem_dem_decrypt_ms"] for r in subset)
        avg_fo_reject = statistics.mean(r["fo_reject_ms"] for r in subset)
        avg_kem_reject = statistics.mean(r["kem_dem_reject_ms"] for r in subset)

        reduce_ratio = (avg_fo - avg_kem) / avg_fo * 100 if avg_fo > 0 else 0
        reject_reduce_ratio = (avg_fo_reject - avg_kem_reject) / avg_fo_reject * 100 if avg_fo_reject > 0 else 0

        print(f"FO 合法解密均值       : {avg_fo:.4f} ms")
        print(f"KEM+DEM 合法解密均值  : {avg_kem:.4f} ms")
        print(f"合法解密降幅          : {reduce_ratio:.2f}%")
        print(f"FO 篡改熔断均值       : {avg_fo_reject:.4f} ms")
        print(f"KEM+DEM 篡改熔断均值  : {avg_kem_reject:.4f} ms")
        print(f"熔断耗时降幅          : {reject_reduce_ratio:.2f}%")

    csv_name = "fs_sm9_fo_vs_kem_dem_benchmark.csv"
    with open(csv_name, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "payload_bytes",
                "payload_bits",
                "iteration",
                "fo_decrypt_ms",
                "kem_dem_decrypt_ms",
                "fo_reject_ms",
                "kem_dem_reject_ms"
            ]
        )
        writer.writeheader()
        writer.writerows(rows)

    print("\n" + "=" * 70)
    print(f"压测完成，结果已导出：{csv_name}")
    print("=" * 70)


if __name__ == "__main__":
    run_benchmark(iterations=100, target_t=9)