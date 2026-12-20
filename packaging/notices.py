"""按默认 CLI 的普通依赖生成发行声明，不包含测试工具和桌面端。"""

import json
import subprocess
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def cargo(*args):
    return subprocess.check_output(['cargo', *args, '--locked'], cwd=ROOT, text=True)


def main():
    # 三种安装包使用同一份声明，即使在另一架构上重打包也不漏掉目标依赖。
    dependencies = set()
    for target in ('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-musl', 'x86_64-pc-windows-msvc'):
        tree = cargo('tree', '-p', 'bee-cli', '--target', target, '--edges', 'normal',
                     '--prefix', 'none', '--format', '{p}')
        for line in tree.splitlines():
            name, version, *_ = line.split()
            dependencies.add((name, version.removeprefix('v')))

    texts = defaultdict(list)
    packages = json.loads(cargo('metadata', '--format-version', '1'))['packages']
    print('Bee CLI 第三方软件声明（Linux x86_64、ARM64 和 Windows x64 默认构建）\n')
    for package in sorted(packages, key=lambda p: (p['name'], p['version'])):
        name, version = package['name'], package['version']
        if (name, version) not in dependencies:
            continue
        dependencies.remove((name, version))
        directory = Path(package['manifest_path']).parent
        if directory.parent == ROOT / 'crates':
            continue
        label = f'{name} {version}'
        source = (f'https://crates.io/crates/{name}/{version}' if package['source']
                  else f'Bee 源码中的 {directory.relative_to(ROOT)}/PATCHES.md')
        print(f"{label} — {package['license']} — {source}")
        notices = [path for path in directory.iterdir() if path.is_file() and
                   path.name.lower().startswith(('license', 'licence', 'notice', 'copying'))]
        if name == 'libmimalloc-sys':
            # crate 根目录只包含 Rust 绑定的许可；默认链接的 C 实现另有版权声明。
            notices.append(directory / 'c_src/mimalloc/v3/LICENSE')
        if not notices:
            # 一些双许可包不随 crate 附文本，选用随 Bee 一起分发的 Apache-2.0。
            if package['license'] != 'MIT OR Apache-2.0':
                raise SystemExit(f'{label} 缺少许可文件，请核对上游分发条款')
            notices = [ROOT / 'vendor/portmapper/LICENSE-APACHE']
        for path in sorted(notices):
            texts[path.read_text(encoding='utf-8').strip()].append(label)
    if dependencies:
        raise SystemExit(f'未解析的依赖：{sorted(dependencies)}')
    for text, labels in texts.items():
        print('\n--- ' + ', '.join(labels) + ' ---\n')
        print(text)


if __name__ == '__main__':
    main()
