# Homebrew formula (tap this repo):
#   brew tap simd3v/facet https://github.com/Simd3v/facet
#   brew trust simd3v/facet
#   brew install --HEAD facet
#
#   facet start
#   (link business Postgres in the UI onboarding)
class Facet < Formula
  desc "Governed Postgres access for AI tools"
  homepage "https://github.com/Simd3v/facet"
  license "Apache-2.0"
  head "https://github.com/Simd3v/facet.git", branch: "main"

  depends_on "node"
  depends_on "uv" => :recommended

  def install
    prefix.install Dir["*"]
    # Install shared UI package deps first so @facet/ui resolves react/@types
    # during Next.js production type-checking, then build the UI once at install.
    ENV["npm_config_cache"] = (buildpath/".npm-cache").to_s
    cd prefix/"packages/ui" do
      system "npm", "install", "--ignore-scripts", "--no-package-lock"
    end
    cd prefix/"apps/control-plane" do
      system "npm", "ci"
      system "npm", "run", "build"
    end
    (bin/"facet").write <<~EOS
      #!/bin/bash
      set -euo pipefail
      export FACET_ROOT="#{prefix}"
      export FACET_UI_DIR="#{prefix}/apps/control-plane"
      if ! command -v uv >/dev/null 2>&1; then
        echo "Install uv (https://github.com/astral-sh/uv), then retry." >&2
        exit 1
      fi
      exec uv run --directory "#{prefix}" --package facet-server facet "$@"
    EOS
    chmod 0755, bin/"facet"
  end

  def caveats
    <<~EOS
      Start Facet, then link your business Postgres in the UI onboarding.
      Control-plane state defaults to SQLite (leave FACET_APP_DSN unset).

        export FACET_SECRET="$(openssl rand -hex 32)"
        export FACET_ADMIN_EMAIL="admin@example.com"
        export FACET_ADMIN_PASSWORD="$(openssl rand -base64 18)"
        export FACET_DATA_DIR="$HOME/.facet/data"
        facet start

      UI:  http://127.0.0.1:3000
      API: http://127.0.0.1:8080/health

      If install failed with "untrusted tap", run:
        brew trust simd3v/facet
    EOS

  end

  test do
    assert_predicate bin/"facet", :exist?
  end
end
