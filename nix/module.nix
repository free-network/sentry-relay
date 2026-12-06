# NixOS module: the relay daemon. On every start it (re)deploys each source's inbox
# and pointer (idempotent; a new inbox wasm moves the pointers), then forwards.
self:
{ config, lib, pkgs, ... }:

let
  cfg = config.services.sentry-relay;
  inherit (lib) mkOption mkEnableOption mkIf types concatStringsSep mapAttrsToList;
in
{
  options.services.sentry-relay = {
    enable = mkEnableOption "sentry-relay, forwarding Sentry reports from Freenet inboxes";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "sentry-relay.packages.\${system}.default";
      description = "The sentry-relay package.";
    };

    keyFile = mkOption {
      type = types.str;
      example = "/etc/sentry-relay/relay.key";
      description = ''
        Seed from `sentry-relay keygen`. An absolute path read by systemd
        (LoadCredential=), so it stays root-only and never enters the Nix store.
      '';
    };

    sources = mkOption {
      type = types.attrsOf types.str;
      example = { clover-search = "https://<key>@o1.ingest.sentry.io/2"; };
      description = "Source name → the Sentry DSN its reports go to.";
    };

    nodeUrl = mkOption {
      type = types.str;
      default = "ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native";
      description = "WebSocket API of the Freenet node.";
    };

    interval = mkOption {
      type = types.ints.positive;
      default = 30;
      description = "Seconds between reads of the inboxes.";
    };
  };

  config = mkIf cfg.enable {
    assertions = [{
      assertion = !lib.hasPrefix builtins.storeDir cfg.keyFile;
      message = "services.sentry-relay.keyFile must not be in the Nix store.";
    }];

    systemd.services.sentry-relay = {
      description = "sentry-relay";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      environment = {
        SENTRY_RELAY_KEY = "%d/key";
        SENTRY_RELAY_NODE = cfg.nodeUrl;
        SENTRY_RELAY_SOURCES = concatStringsSep "," (mapAttrsToList (n: d: "${n}=${d}") cfg.sources);
        SENTRY_RELAY_INTERVAL = toString cfg.interval;
      };
      serviceConfig = {
        DynamicUser = true;
        LoadCredential = "key:${cfg.keyFile}";
        ExecStartPre = "${lib.getExe cfg.package} deploy";
        ExecStart = "${lib.getExe cfg.package} run";
        Restart = "always";
        RestartSec = "60s";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
      };
    };
  };
}
