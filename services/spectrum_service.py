"""RF Spectrum Channel Overlap Visualizer & Best-Channel Advisor Service."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, List

from models.entities import AccessPoint

NON_OVERLAPPING_24GHZ = (1, 6, 11)
PREFERRED_5GHZ_CHANNELS = (36, 40, 44, 48, 149, 153, 157, 161)


@dataclass
class ChannelOverlapCurve:
    """Smooth 20 MHz RF envelope curve for plotting an AP on the 2.4 GHz spectrum."""

    ssid: str
    bssid: str
    channel: int
    signal_dbm: int
    is_rogue: bool
    x_channels: List[float]
    y_dbm: List[float]


@dataclass
class SpectrumRecommendation:
    """RF congestion summary and optimal non-overlapping channel recommendation."""

    recommended_24ghz_channel: int
    recommended_5ghz_channel: int
    channel_interference_scores: Dict[int, float] = field(default_factory=dict)
    curves_24ghz: List[ChannelOverlapCurve] = field(default_factory=list)
    summary_text: str = ""


class SpectrumAnalysisService:
    """Computes 2.4 GHz / 5 GHz channel overlap interference and recommends optimal channels."""

    FLOOR_DBM = -100.0

    def analyze(self, access_points: List[AccessPoint]) -> SpectrumRecommendation:
        curves_24: List[ChannelOverlapCurve] = []
        scores_24: Dict[int, float] = {ch: 0.0 for ch in range(1, 14)}
        scores_5: Dict[int, float] = {ch: 0.0 for ch in PREFERRED_5GHZ_CHANNELS}

        for ap in access_points:
            sig = max(self.FLOOR_DBM, min(-20.0, float(ap.signal_dbm)))
            weight = max(1.0, (sig - self.FLOOR_DBM) / 10.0)

            if 1 <= ap.channel <= 13:
                # 20 MHz 802.11 channel spans roughly +/- 2 channels (co-channel + adjacent overlap)
                for ch in range(1, 14):
                    dist = abs(ch - ap.channel)
                    if dist == 0:
                        scores_24[ch] += weight * 1.0
                    elif dist == 1:
                        scores_24[ch] += weight * 0.65
                    elif dist == 2:
                        scores_24[ch] += weight * 0.30
                    elif dist == 3:
                        scores_24[ch] += weight * 0.10

                curves_24.append(self._build_bell_curve(ap, sig))

            elif ap.channel in scores_5:
                scores_5[ap.channel] += weight

        best_24 = min(NON_OVERLAPPING_24GHZ, key=lambda c: (scores_24[c], c))
        best_5 = min(PREFERRED_5GHZ_CHANNELS, key=lambda c: (scores_5[c], c))

        all_scores = {**scores_24, **scores_5}
        summary = (
            f"Recommended 2.4 GHz Channel: Ch {best_24} (interference score {scores_24[best_24]:.1f}) | "
            f"Recommended 5 GHz Channel: Ch {best_5} (interference score {scores_5[best_5]:.1f})"
        )

        return SpectrumRecommendation(
            recommended_24ghz_channel=best_24,
            recommended_5ghz_channel=best_5,
            channel_interference_scores={k: round(v, 2) for k, v in all_scores.items()},
            curves_24ghz=curves_24,
            summary_text=summary,
        )

    def _build_bell_curve(self, ap: AccessPoint, peak_dbm: float) -> ChannelOverlapCurve:
        """Build a 20 MHz bell-curve envelope centered at ap.channel (+/- 2.2 channels)."""
        xs: List[float] = []
        ys: List[float] = []
        center = float(ap.channel)
        half_width = 2.2
        steps = 24
        for i in range(steps + 1):
            offset = -half_width + (2 * half_width * i / steps)
            x_val = center + offset
            # Raised cosine / Gaussian-like RF spectral mask
            attenuation = math.exp(-0.5 * (offset / 0.95) ** 2)
            y_val = self.FLOOR_DBM + (peak_dbm - self.FLOOR_DBM) * attenuation
            xs.append(round(x_val, 2))
            ys.append(round(y_val, 2))

        return ChannelOverlapCurve(
            ssid=ap.ssid,
            bssid=ap.bssid,
            channel=ap.channel,
            signal_dbm=ap.signal_dbm,
            is_rogue=ap.is_rogue_flagged,
            x_channels=xs,
            y_dbm=ys,
        )
