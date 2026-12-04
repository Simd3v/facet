# Homebrew formula (tap this repo):
#   brew tap simd3v/facet https://github.com/Simd3v/facet
#   brew install --HEAD facet
#
#   export FACET_DSN='postgresql://…'
#   facet start
class Facet < Formula
  desc "Governed Postgres access for AI tools"
  homepage "https://github.com/Simd3v/facet"
  license "Apache-2.0"
  head "https://github.com/Simd3v/facet.git", branch: "main"

  depends_on "node"
  depends_on "uv" => :recommended

  def install
    prefix.install Dir["*"]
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
      FACET_DSN is your business Postgres (required).
      Control-plane state defaults to SQLite (leave FACET_APP_DSN unset).

        export FACET_SECRET="$(openssl rand -hex 32)"
        export FACET_DSN='postgresql://USER:PASSWORD@HOST:5432/YOUR_DB'
        facet start

      UI:  http://127.0.0.1:3000
      API: http://127.0.0.1:8080/health
    EOS

  end

  test do
    assert_predicate bin/"facet", :exist?
  end
end
