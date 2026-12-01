[Русский](README.md)

# KedrTM for OpenWrt

KedrTM manages routing, DNS, and proxies through the OpenWrt web interface.

## Installation

1. Connect to your ARM64 router running OpenWrt 25.12 over SSH and sign in as `root`.
2. Run this command.

   ```sh
   script=$(mktemp) && wget -O "$script" https://raw.githubusercontent.com/TavernMaster/KedrTM/main/install.sh && sh "$script"
   ```

3. Open your router's web interface and go to **Services → KedrTM**.

The installer detects the firmware architecture and installs the main KedrTM
package. Choose optional components in the **Modules** tab. Connect a module
repository to enable installation from that tab. [Module repository setup (Russian)](router-manager/package/RUST-MODULES.md#установка-и-обновление)

## Updates and repair

Run the same command to update KedrTM to the latest stable release or to restore
damaged files in the installed package. The installer preserves rules, profiles,
and installed modules. You can also use the **Update** button in the KedrTM header
for routine updates.
