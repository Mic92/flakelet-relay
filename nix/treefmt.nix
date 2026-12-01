{ pkgs, ... }:
{
  runtimeInputs = [
    pkgs.actionlint
    pkgs.nixfmt
    pkgs.rustfmt
  ];
  settings = {
    excludes = [ "target/*" ];
    formatter = {
      actionlint = {
        command = "actionlint";
        includes = [
          ".github/workflows/*.yml"
          ".github/workflows/*.yaml"
        ];
      };
      nixfmt = {
        command = "nixfmt";
        includes = [ "*.nix" ];
      };
      rustfmt = {
        command = "rustfmt";
        options = [
          "--config"
          "skip_children=true"
          "--edition"
          "2024"
        ];
        includes = [ "*.rs" ];
      };
    };
  };
}
