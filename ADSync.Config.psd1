@{
    # Configuration settings for Active Directory synchronization
    #
    # Commented-out examples are provided for customization
    # Refer to the documentation for details on each setting
    # Customize any settings as needed for your environment
    # Uncomment the lines (remove the leading #) to enable them

    # Example: Specify a domain controller to connect to (optional)
    # domainController = "dc01.corp.example.com"

    # Example: Classification rules for user types
    # classificationRules = @{
    #     isServiceAccount = @{
    #         Groups       = @("Service Accounts")
    #         OUs          = @("OU=Service Accounts,DC=example,DC=com")
    #         NamePatterns = @("svc_*", "sa_*")
    #         DescPatterns = @("*SQL Service*", "*Service Account*")
    #         Usernames    = @("svc_special")
    #     }
    #     isAdmin = @{
    #         Groups       = @("Domain Admins", "Enterprise Admins")
    #         OUs          = @("OU=Admins,DC=example,DC=com")
    #         NamePatterns = @("admin_*")
    #         DescPatterns = @("*Admin*", "*Administrator*")
    #         Usernames    = @("Administrator")
    #     }
    #     isExecutive = @{
    #         Groups       = @("Executives")
    #         OUs          = @("OU=Executives,DC=example,DC=com")
    #         NamePatterns = @("exec_*")
    #         DescPatterns = @("*Executive*", "*VP*", "*CFO*")
    #         Usernames    = @("ceo", "cfo")
    #     }
    #     isExternalAccount = @{
    #         Groups       = @("External Users")
    #         OUs          = @("OU=External,DC=example,DC=com")
    #         NamePatterns = @("ext_*")
    #         DescPatterns = @("*Contractor*", "*Vendor*")
    #         Usernames    = @("contractor1")
    #     }
    #     isAgentic = @{
    #         Groups       = @("Agentic Accounts")
    #         OUs          = @("OU=Agentic,DC=example,DC=com")
    #         NamePatterns = @("agentic_*", "bot_*", "auto_*")
    #         DescPatterns = @("*Agentic*", "*Automation*", "*Bot*")
    #         Usernames    = @("agentic_bot")
    #     }
    #     isDeviceAdmin = @{
    #         Groups       = @("Network Device Admins", "Firewall Admins")
    #         OUs          = @("OU=Device Admins,DC=example,DC=com")
    #         NamePatterns = @("netadmin_*", "tacacs_*")
    #         DescPatterns = @("*TACACS*", "*Network Device Admin*")
    #         Usernames    = @("switch_admin")
    #     }
    #     isTier0 = @{
    #         Groups       = @("Tier 0 Accounts")
    #         OUs          = @("OU=Tier 0,DC=example,DC=com")
    #         NamePatterns = @("tier0_*")
    #         DescPatterns = @("*Tier 0*")
    #         Usernames    = @("tier0_admin")
    #     }
    # }

    # Example: Add more attributes to exclude (these are appended to the default internal list)
    # additionalExcludedAttributes = @(
    #     "jpegPhoto",
    #     "msDS-CloudExtensions"
    # )

    # Example: Only include these security groups in group membership uploads
    # specifiedGroups = @("Domain Admins", "HR", "Finance", "IT Support")

    # Example: Custom attribute mapping for userType
    # The values on the left are examples of customer-defined values stored in the
    # selected AD attribute. The values on the right must be one of the predefined
    # CII user types: employee, admin, service, external, or executive.
    # This mapping does not create new CII user types.
    # customAttributeMapping = @{
    #     AttributeName = "yourCustomAttribute"
    #     ValueMappings = @{
    #         "user.contractor"       = "external"
    #         "user.employee.regular" = "employee"
    #         "user.admin"            = "admin"
    #         "user.service"          = "service"
    #         "user.executive"        = "executive"
    #     }
    #     DefaultUserType = "employee"
    # }

    # Example: Specify the attribute that refers to the person responsible for an account
    # This is useful where NHI accounts are managed by someone else.
    # accountOwnerAttribute = "extensionAttribute2"

    # Example: Include/exclude rules
    # includeRules = @{
    #     OUs          = @("OU=Active Users,DC=example,DC=com")
    #     NamePatterns = @("user_*")
    # }
    # excludeRules = @{
    #     OUs          = @("OU=Test Accounts,DC=example,DC=com")
    #     NamePatterns = @("test*", "temp*")
    # }
}
