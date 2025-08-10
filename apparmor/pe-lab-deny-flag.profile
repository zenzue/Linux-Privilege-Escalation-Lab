#include <tunables/global>

/** pe-lab-deny-flag **/
profile pe-lab-deny-flag flags=(attach_disconnected,mediate_deleted) {
  file,
  network,
  capability,
  mount,

  deny /root/ r,
  deny /root/flag.txt r,

  / r,
  /** r,
  /proc/** r,
  /sys/** r,
  /dev/** rwm,
  /tmp/** rwk,
  /run/** rwk,
  /var/tmp/** rwk,

  /** mr,
}
