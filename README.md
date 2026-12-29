# python-audit-log

Audit logging library for Python

## Usage

`pip install iceye-audit-log`

Then in your applications:

`from audit_log.log import log`

When using the log function, you should wrap it in a try-except block to catch any exceptions that might be raised. For example:

```python
from audit_log.log import log

try:
    log(...)
except AuditError:
    logger.exception("Failed to log audit event")
```

## Contributing

This project is mostly for internal use, however it is made public as the concept of audit logging is quite generic.
We are careful about accepting contributions and those would have to align with our needs.
Reviews and issues will be considered time-permitting.
