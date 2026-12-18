function apiNotFound(req, res, next) {
  
  if (res.headersSent) {
    return next();
  }
  
  const dashboardAPIs = [
    '/soc', '/alerts', '/incidents', '/hunt', '/policies',
    '/audit', '/threats', '/logger', '/sources', '/geo',
    '/auth', '/integrations', '/routes', '/ai'
  ];
  
  const isDashboardAPI = dashboardAPIs.some(api => 
    req.path.startsWith(api)
  );
  
  if (isDashboardAPI) {
    return res.status(404).json({
      success: false,
      error: 'API route not found',
      path: req.originalUrl,
    });
  }
  
  next();
}

module.exports = { apiNotFound };
