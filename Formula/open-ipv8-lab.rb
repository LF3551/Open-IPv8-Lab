class OpenIpv8Lab < Formula
  include Language::Python::Virtualenv

  desc "Experimental userspace IPv8 toolkit (draft-thain-ipv8-04)"
  homepage "https://github.com/LF3551/Open-IPv8-Lab"
  url "https://github.com/LF3551/Open-IPv8-Lab/archive/refs/tags/v0.20.0.tar.gz"
  sha256 "948546acf03b6fe7a9bedd2709b6163620013853746add5b9db4923d6e9afc5e"
  license "Apache-2.0"

  depends_on "python@3.13"

  def install
    virtualenv_install_with_resources
  end

  test do
    output = shell_output("#{bin}/ipv8lab --help")
    assert_match "Usage", output
  end
end
