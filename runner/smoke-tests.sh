#!/bin/bash

############
# Smoke Test
# 1. create a space
# 2. create oracle db (it takes a while)
# 3. push auditor app
# 4. bind db to auditor app
# 5. run auditor skipping customer controls, expect success

# CF_USERNAME
# CF_PASSWORD
cf auth

cf target -o "$CF_ORG"
cf create-space "$CF_SPACE"
cf target -s "$CF_SPACE"
cf create-service aws-rds medium-oracle-se2 oracle-db --wait

# CF_DOCKER_PASSWORD
# AWS_ACCT
# AWS_REGION
# ECR_IMAGE = $(AWS_ACCT).dkr.ecr.$(AWS_REGION).amazonaws.com/cg-cinc-auditor:latest
cf push auditor --docker-image "$ECR_IMAGE" --docker-username "$CF_DOCKER_USER" --health-check-type process
cf bs auditor oracle-db
cf restart auditor


if ! cf ssh auditor -c "/usr/local/bin/cf-ssh-validation.sh --skip-customer-controls-expect-no-failure"; then
     exit 1
fi

# Cleanup
# cf delete-all-the-things


#######
# Bonus 1 - Ensure lack of customer controls fail validation
# 6. run auditor on all controls, expect failure


if ! cf ssh auditor -c "/usr/local/bin/cf-ssh-validation.sh --all-controls-expect-failures"; then
     exit 1
fi


#######
# Bonus 2 - Validate customer applied controls pass validation
# 7. push client update app # in runner/sqlcl-cf
# 8. apply controls per below
# 9. run auditor on all controls, expect success
# 10. clean up

# do stuff...


if ! cf ssh auditor -c "/usr/local/bin/cf-ssh-validation.sh --all-controls-expect-no-failure"; then
     exit 1
fi
