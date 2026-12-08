#
# unit tests
#
# The module sources are compiled directly into each test binary so that
# internal (static) helpers stay internal to the module while remaining
# reachable from the tests.
#

test_compat = executable(
    'test_compat',
    'test_compat.c',
    '../src/pam_ipmisave/pam_ipmisave.c',
    dependencies: [pam, crypto],
    include_directories: include_directories('../src/pam_ipmisave'),
)
test('compat', test_compat, args: [root])
