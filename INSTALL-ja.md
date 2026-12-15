# CVEDeck 日本語版のインストール

Kali Linux Rolling のデスクトップ環境（amd64）を対象とします。ARM64 は未対応です。
`dpkg --print-architecture` で amd64 と表示されることを確認してください。
既存の CVEDeck と同じ実行ファイル名とデータ領域を使用します。更新前にはアプリを終了し、
必要に応じてデータディレクトリを安全な場所にバックアップしてください。設定には API キーが含まれる場合があります。

## deb からインストール

deb と同名の .sha256 ファイルを同じディレクトリに保存し、そこで次のコマンドを実行します。
チェックサムの検証が失敗した場合はインストールを中止してください。

```sh
sha256sum -c cvedeck_0.2.0-1+ja1_amd64.deb.sha256 &&
sudo apt update &&
sudo apt install ./cvedeck_0.2.0-1+ja1_amd64.deb
```

アプリケーションメニューから CVEDeck を選ぶか、一般ユーザーで次を実行します。

```sh
cvedeck
```

新規環境では日本語で起動します。設定画面で日本語と英語を切り替えられます。
文字が四角で表示される場合は `sudo apt install fonts-noto-cjk` を実行してアプリを再起動してください。
初回は自動で外部フィードの同期が始まります。同期完了後に検索結果と詳細画面を確認してください。
AI 機能や自動通信を無効化したビルドではありません。

## ソースから作成する場合

Rust 安定版と Cargo を用意し、リポジトリのルートで実行します。
Tauri CLI は不要です。ビルドにはネットワーク接続が必要です。

```sh
sudo apt update
sudo apt install build-essential pkg-config libwebkit2gtk-4.1-dev libgtk-3-dev libssl-dev librsvg2-dev libxdo-dev libayatana-appindicator3-dev file python3 dpkg ca-certificates
./tools/build-deb.sh
cd dist
```

出力された deb と .sha256 を使い、上記のインストール手順に進みます。
同じバージョンを再導入する場合は apt install に --reinstall を付けます。

## アンインストール

```sh
sudo apt remove cvedeck
```

既定の保存先は `~/.local/share/io.github.hacker2025998.cvedeck/` です。
XDG_DATA_HOME を設定している場合はその直下にあります。
パッケージの削除後も、データベースや API キーを含むユーザー設定は残ります。
