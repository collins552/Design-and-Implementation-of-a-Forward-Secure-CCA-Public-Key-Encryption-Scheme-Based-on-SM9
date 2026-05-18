# Design-and-Implementation-of-a-Forward-Secure-CCA-Public-Key-Encryption-Scheme-Based-on-SM9\
本项目基于https://github.com/happyXinx/SM9_python 所提供的SM9调用接口，在复现黄文峰等人的论文《基于SM9的前向安全公钥加密方案》成果的基础上设计与实现CCA扩展方案。
本项目针对原始 FS‑SM9 前向安全公钥加密方案仅支持选择明文攻击安全、缺乏密文篡改校验机制的问题，基于国密 SM9 标识密码与时间二叉树私钥更新机制，设计并实现两种抗选择密文攻击（CCA）扩展方案。项目复现 FS‑SM9 密钥封装核心流程，完成时间段路径映射、私钥栈更新、密钥封装与解封装；提出 FS‑SM9‑FO 方案，通过 FO 转换与重封装校验检测异常密文；设计 FS‑SM9‑KEM+DEM 方案，采用密钥分离、SM4‑CTR 对称加密与 MAC 标签验证保障密文完整性。安全性分析表明，两类方案均可在密文篡改时拒绝输出明文。实验验证方案正确性、前向安全与历史密文阻断能力，FS‑SM9‑KEM+DEM 在合法解密与篡改拒绝场景下，耗时较 FO 方案降低约 57.9%，性能更优。
