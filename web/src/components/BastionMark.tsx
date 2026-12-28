type Props = {
  size?: number;
};

export const BASTION_FORT_OUTER_PATH =
  "M13.30 8.51 L16.00 2.60 L18.70 8.51 L22.29 11.12 L28.74 11.86 L23.96 16.25 L22.58 20.48 L23.88 26.84 L18.22 23.65 L13.78 23.65 L8.12 26.84 L9.42 20.48 L8.04 16.25 L3.26 11.86 L9.71 11.12 Z";
export const BASTION_COURTYARD_PATH =
  "M16.00 10.10 L21.61 14.18 L19.47 20.77 L12.53 20.77 L10.39 14.18 Z";
export const BASTION_CITADEL_PATH =
  "M16.00 12.15 L19.66 14.81 L18.26 19.11 L13.74 19.11 L12.34 14.81 Z";
export const BASTION_KEEP_PATH =
  "M16.00 14.10 L17.81 15.41 L17.12 17.54 L14.88 17.54 L14.19 15.41 Z";

/** Top-down five-bastion star-fort used in the rail and favicon. */
export function BastionMark({ size = 28 }: Props) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      aria-hidden="true"
      focusable="false"
    >
      <rect width="32" height="32" rx="3" fill="#0b0f14" />
      <path fill="#2d72d2" d={BASTION_FORT_OUTER_PATH} />
      <path fill="#11161d" d={BASTION_COURTYARD_PATH} />
      <path fill="#2d72d2" d={BASTION_CITADEL_PATH} />
      <path fill="#11161d" d={BASTION_KEEP_PATH} />
    </svg>
  );
}
