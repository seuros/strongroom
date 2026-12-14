# frozen_string_literal: true

# Delegated grants: the application serves OAuth 2.1 on the wire (discovery,
# registration, the consent page, the token endpoint, bearer protection) while
# Strongroom keeps the grants. Framework-light: Rails glue lives in
# `strongroom/delegation/rails`, loaded by `strongroom/rails`.
require_relative "errors"
require_relative "delegation/rules"
require_relative "delegation/types"
require_relative "delegation/service"
require_relative "delegation/config"
require_relative "delegation/registration"
require_relative "delegation/authorization"
require_relative "delegation/transaction"
require_relative "delegation/token_endpoint"
require_relative "delegation/revocation"
require_relative "delegation/bearer"
require_relative "delegation/adapter"
