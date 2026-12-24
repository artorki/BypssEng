import logging

logger = logging.getLogger("NetAnalyzer")


class AdaptiveStatistics:
    def __init__(self, telemetry_db):
        self.db = telemetry_db

    async def get_counts(self, condition):
        return await self.db.outcome_counts(condition)

    async def get_strategy_posterior(self, strategy_name, condition):
        wins, count = (await self.get_counts(condition)).get(strategy_name, (0, 0))
        return (wins + 1) / (count + 2)

    async def get_confidence(self, strategy_name, condition):
        _, count = (await self.get_counts(condition)).get(strategy_name, (0, 0))
        return count / (count + 4)
