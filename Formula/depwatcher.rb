class Depwatcher < Formula
  include Language::Python::Virtualenv

  desc "Scan dependency manifests for known malware and vulnerabilities"
  homepage "https://github.com/luisgsilva950/depwatcher"
  url "https://github.com/luisgsilva950/depwatcher/releases/download/v0.5.3/depwatcher-0.5.3-py3-none-any.whl", using: :nounzip
  sha256 "b1fd820ef287065d88fff6806a780f0bc8ddc635bf1a6ff70503e9a74c61d0e1"
  license "MIT"

  depends_on arch: :arm64
  depends_on "libyaml"
  depends_on :macos
  depends_on "python@3.14"

  resource "cvss" do
    url "https://files.pythonhosted.org/packages/63/6d/fe2c65b94a28ae0481dc254e8cd664b82390069003bea945076d8a445f2b/cvss-3.6-py2.py3-none-any.whl", using: :nounzip
    sha256 "e342c6ad9c7eb69d2aebbbc2768a03cabd57eb947c806e145de5b936219833ea"
  end

  resource "packaging" do
    url "https://files.pythonhosted.org/packages/ba/7b/5504f91c9c2733f693d7759e50ede5d27119d4da7e5836c46d3b5ff81d56/packaging-26.4-py3-none-any.whl", using: :nounzip
    sha256 "81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2"
  end

  resource "pip" do
    url "https://files.pythonhosted.org/packages/07/25/ee8c38ae72d66b844ce8eb9711ba905dba21ca1a8a0c960057c41cd23337/pip-26.3-py3-none-any.whl", using: :nounzip
    sha256 "f3b60b20ffaadd4415ed7957212a38ac63fa4c5fa375bd0f4a797777940fad13"
  end

  resource "poetry-core" do
    url "https://files.pythonhosted.org/packages/b7/25/7ed0a2ea4fe12f7fd0394387b5debbcd6fdbd06e5ac9daab96ba11471da8/poetry_core-2.5.0-py3-none-any.whl", using: :nounzip
    sha256 "98ee465b66f7e14bb9fbe68fb5e00d0cff184f036993ec94610ae4b5612f3add"
  end

  resource "pyobjc-core" do
    url "https://files.pythonhosted.org/packages/1d/91/3022d410b18feb976ddd76ebc996f876de19d0e8aba9666ad7709048863f/pyobjc_core-13.1-cp314-cp314-macosx_10_15_universal2.whl", using: :nounzip
    sha256 "46f7e1cbc9280c2ec6affb8d7ff463912c8f19b4718ae94add0f392340180125"
  end

  resource "pyobjc-framework-cocoa" do
    url "https://files.pythonhosted.org/packages/1f/1a/b99521999b9f54b89aad928ddff0faad507abfe33bc46599454bfa48a4b2/pyobjc_framework_cocoa-12.2.2-cp314-cp314-macosx_10_15_universal2.whl", using: :nounzip
    sha256 "889d7bbd4ba2d4941078bfbbfb882138e51dbead27df006abfe0f2e0d49b5b2e"
  end

  resource "pyyaml" do
    url "https://files.pythonhosted.org/packages/71/40/de4380acb2bcc733f502a7c8562b08f741890741dcaa8a7f018c87acc060/pyyaml-6.0.4-cp314-cp314-macosx_11_0_arm64.whl", using: :nounzip
    sha256 "7335809813ec838d9cd334b1744cda33deb141c9ef23a9c0df371c37980d3851"
  end

  def install
    venv = virtualenv_create(libexec, "python3.14", system_site_packages: false)
    resources.each do |r|
      r.stage { venv.pip_install Dir["*.whl"].fetch(0) }
    end
    venv.pip_install_and_link buildpath/"depwatcher-#{version}-py3-none-any.whl"
    # LaunchAgents must invoke the current keg even after brew cleanup removes this one.
    scheduler = libexec/Language::Python.site_packages("python3.14")/"depwatcher/scheduler.py"
    inreplace scheduler, "Path(sys.executable).with_name('depwatcher')", "'#{opt_libexec}/bin/depwatcher'"
  end

  test do
    assert_equal "depwatcher #{version}", shell_output("#{bin}/depwatcher --version").strip
    assert_match "npm", shell_output("#{bin}/depwatcher ecosystems")
    system libexec/"bin/python", "-c", "import depwatcher.menubar"
    (testpath/"package-lock.json").write('{"lockfileVersion":3,"packages":{"":{}}}')
    report = JSON.parse(shell_output("#{bin}/depwatcher scan --format json #{testpath}"))
    assert_equal true, report.fetch("coverage").fetch("complete")
  end
end
