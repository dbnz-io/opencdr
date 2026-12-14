// Extend the generated processor rule without replacing its CloudFormation identity.
module.exports = async ({ resolveVariable }) => {
  const service = await resolveVariable('self:service');
  const stage = await resolveVariable('self:provider.stage');
  const events = await resolveVariable('self:functions.processor.events');
  const matches = events.flatMap((event, index) =>
    event.eventBridge?.pattern?.$or?.some(
      (branch) => branch['detail-type']?.includes('AWS API Call via CloudTrail')
    )
      ? [index + 1]
      : []
  );
  if (matches.length !== 1) {
    throw new Error('Expected one CloudTrail EventBridge rule for the OpenCDR processor');
  }

  // Serverless 4.45 derives this logical ID from the function name and event index.
  const name = [service, stage, 'processor', 'rule', matches[0]]
    .join('').replace(/[^0-9A-Za-z]/g, '');
  const logicalId = name[0].toUpperCase() + name.slice(1) + 'EventBridgeRule';
  return {
    [logicalId]: { Properties: { State: 'ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS' } },
  };
};
