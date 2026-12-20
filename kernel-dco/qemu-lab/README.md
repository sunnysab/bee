# 内核 DCO 的 QEMU 测试环境

本目录保存内核模块相关的隔离 QEMU 测试环境脚本、配置和测试源码。镜像、内核包、内核构建树、Rust 工具链、内核模块和测试签名材料等大文件由各子目录的 `.gitignore` 排除，仅保留在本地工作树，不随仓库提交。

## dco/

供 `kernel-dco/qemu-endpoint.py` 使用的基础输入，完整参数和客体行为见 `kernel-dco/README.md` 的「自动化内核端点端到端验证」：

- `base-root.img`：ext4 基础根镜像，包含 Python 3、`ip`、`mount` 和 `kmod`
- `kernel-package/usr/lib/modules/7.3.6-arch1-2.1/vmlinuz`：客体内核
- `modules/`：客体内核模块
- `kernel-build/`：匹配客体内核的构建树
- `rust/`：匹配内核 Rust 元数据的 `rustc` 和动态库

在仓库根目录执行：

```sh
python3 kernel-dco/qemu-endpoint.py \
  --bee target/release/bee \
  --kernel kernel-dco/qemu-lab/dco/kernel-package/usr/lib/modules/7.3.6-arch1-2.1/vmlinuz \
  --rootfs kernel-dco/qemu-lab/dco/base-root.img \
  --modules kernel-dco/qemu-lab/dco/modules \
  --kernel-build kernel-dco/qemu-lab/dco/kernel-build \
  --rustc kernel-dco/qemu-lab/dco/rust/bin/rustc \
  --rustc-lib-dir kernel-dco/qemu-lab/dco/rust/lib
```

`--module` 可以直接提供已构建的 `bee_dco.ko`，省略 `--kernel-build`、`--rustc` 和 `--rustc-lib-dir`。

## dkms/

客体初始化脚本，作为客体 `/init` 使用：

- `init-dkms-autoload.sh`：安装 DKMS 软件包、检查模块别名与无特权 Generic Netlink 查询自动加载，再检查卸载清理
- `init-extract.sh`：安装 DKMS 软件包并验证模块构建产物
- `init-prebuilt.sh`：安装预编译模块软件包并验证加载

`rootfs/` 是已准备好的 Arch 客体根文件系统，含 `/packages` 下的软件包和客体 `/usr`，内核版本 `7.3.6-arch1-2.1`。这些大文件均由 `.gitignore` 排除。使用前把选定的初始化脚本放到镜像根目录的 `/init`，准备匹配的客体内核并启动 QEMU；宿主需要 QEMU 和 `debugfs`/`e2fsck`。

## secure-boot/

隔离 OVMF Secure Boot 客体实验，仅用于本地验证，不是发行必需项：

- `launcher.c`：把 `db_esl.h` 中的测试证书列表写入 MokListRT 后加载 `guest.efi`
- `bee.conf`、`loader.conf`：测试启动配置
- `root/init`、`root/verify.py`：客体初始化与用户态回退、基准检查脚本
- `db_esl.h`、`keys/`、镜像、EFI 文件、内核模块和根文件系统内容均由 `.gitignore` 排除。`keys/` 是仅用于本机 QEMU 的测试密钥；重新生成后需重新编译 `launcher.so`。

## crypto-bench/

内核密码学原语基准的 QEMU 客体源码与配置：

- `init.c`：initramfs 的 `init`
- `mod/measure.c`、`mod/Kbuild`：测试内核模块源码
- `keycheck/.config`、`latency/.config`：客体内核配置
- 构建产物、initramfs 镜像和日志由 `.gitignore` 排除

设计说明见本地文档 `docs/research/kernel-dco.md`。
