require 'minitest/autorun'
require 'logger'
require_relative '../esxi_vm'

# Graceful, verified source power-off for VMware warm-import cutover:
# no hard power-off fallback and no automatic restart of the source.
class FakeESXiClient
    attr_reader :calls

    def initialize(states, tools: true, shutdown_ok: true, autostart_ok: true)
        @states = states
        @tools = tools
        @shutdown_ok = shutdown_ok
        @autostart_ok = autostart_ok
        @calls = []
    end

    def vm_state(_id)
        @calls << :state
        @states.length > 1 ? @states.shift : @states.first
    end

    def vm_summary(_id)
        @tools ? 'toolsStatus = "toolsOk" toolsRunningStatus = "guestToolsRunning"' : 'toolsStatus = "toolsNotRunning"'
    end

    def shutdown_vm(_id, vmware_tools = false)
        @calls << (vmware_tools ? :graceful_shutdown : :hard_power_off)
        @shutdown_ok
    end

    def disable_vm_autostart(_id)
        @calls << :disable_autostart
        @autostart_ok
    end

    def start_vm(_id)
        @calls << :start
    end
end

class ESXiGracefulCutoverTest < Minitest::Test
    def vm_with(client)
        vm = ESXi::VirtualMachine.allocate
        vm.instance_variable_set(:@client, client)
        vm.instance_variable_set(:@id, '42')
        vm.instance_variable_set(:@name, 'web-01')
        vm.instance_variable_set(:@logger, Logger.new(nil))
        vm.define_singleton_method(:load_summary) { @summary = @client.vm_summary(@id) }
        vm
    end

    def test_graceful_shutdown_waits_for_verified_power_off
        client = FakeESXiClient.new(['Powered on', 'Powered on', 'Powered off'])
        assert vm_with(client).graceful_shutdown(5, 0)
        assert_includes client.calls, :graceful_shutdown
        assert_includes client.calls, :disable_autostart
        refute_includes client.calls, :hard_power_off
        refute_includes client.calls, :start
    end

    def test_autostart_failure_refuses_shutdown
        client = FakeESXiClient.new(['Powered on'], autostart_ok: false)
        refute vm_with(client).graceful_shutdown(5, 0)
        assert_includes client.calls, :disable_autostart
        refute_includes client.calls, :graceful_shutdown
    end

    def test_already_off_requires_autostart_acknowledgment
        client = FakeESXiClient.new(['Powered off'], autostart_ok: false)
        refute vm_with(client).graceful_shutdown(5, 0)
        assert_includes client.calls, :disable_autostart
        client = FakeESXiClient.new(['Powered off'])
        assert vm_with(client).graceful_shutdown(5, 0)
        refute_includes client.calls, :graceful_shutdown
    end

    def test_unrecognized_state_never_shuts_down
        client = FakeESXiClient.new(['Suspended'])
        refute vm_with(client).graceful_shutdown(5, 0)
        refute_includes client.calls, :disable_autostart
        refute_includes client.calls, :graceful_shutdown
    end

    def test_missing_vmware_tools_refuses_without_hard_power_off
        client = FakeESXiClient.new(['Powered on'], tools: false)
        refute vm_with(client).graceful_shutdown(5, 0)
        refute_includes client.calls, :hard_power_off
        refute_includes client.calls, :graceful_shutdown
    end

    def test_timeout_never_forces_power_off_or_restarts_source
        client = FakeESXiClient.new(['Powered on'])
        refute vm_with(client).graceful_shutdown(0, 0)
        refute_includes client.calls, :hard_power_off
        refute_includes client.calls, :start
    end

    def test_unreadable_state_refuses
        client = FakeESXiClient.new([nil])
        refute vm_with(client).graceful_shutdown(5, 0)
        refute_includes client.calls, :graceful_shutdown
    end
end
