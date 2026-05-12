class RiskScorer:

    def score(self, df):

        df["score"] = (
            df["soc_sqli"] * 4 +
            df["soc_xss"] * 3 +
            df["soc_lfi"] * 4 +
            df["soc_cmd"] * 5 +
            (df["abuse_score"] > 50).astype(int) * 3
        )

        df["decision"] = df["score"].apply(self._decision)

        return df

    def _decision(self, score):
        if score >= 6:
            return "BLOCK"
        elif score >= 2:
            return "ALERT"
        else:
            return "OK"