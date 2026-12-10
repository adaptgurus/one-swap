require 'tempfile'
require 'digest'
require 'json'
require 'time'
require 'yaml'
require_relative 'esxi_client'

module ESXi; end

#
# Virtual Machine entity controlled by an ESXi SSH client
#
class ESXi::VirtualMachine

    # output from vim-cmd vmsvc/getallvms
    VM_INFO_KEYS = [:vmid, :name, :file, :guest_os, :version, :annotation]

    STATES ={
        :RUNNING  => 'Powered on',
        :POWEROFF => 'Powered off'
    }
    VIRT_V2V_OPTIONS_EXTRA = '-v --machine-readable'

    def initialize(esxi_client, getallvms_info)
        self.class.validate_vm_info(getallvms_info)
        @client = esxi_client
        @logger = esxi_client.logger

        @name = getallvms_info[:name]
        @id = getallvms_info[:vmid]
        @os = getallvms_info[:guest_os]
        @version = getallvms_info[:version]
        @annotation = getallvms_info[:annotation]

        file = getallvms_info[:file]
        @datastore = file.split(' ').first.slice(1..-2)
        @vm_storage = "#{ESXi::Client::DATASTORES_PATH}/#{@datastore}/#{@name}"
        @clone_dir = "#{@vm_storage}/vmkfstools_output"
        @vmx_file = "#{@vm_storage}/#{@name}.vmx"
        @vmx = {}
    end

    def shutdown
        @client.shutdown_vm(@id)
    end

    # Cutover-safe source shutdown. A warm (delta) cutover must quiesce the
    # guest gracefully and prove the VM is powered off before the final
    # snapshot delta is read. There is deliberately no hard power-off fallback
    # and the source is never restarted automatically once shutdown starts:
    # a timeout or missing VMware Tools leaves the operation for explicit
    # operator reconciliation instead of risking data loss or dual running.
    # Bounded: a malformed, non-positive or excessive override falls back to
    # the default instead of raising at load or timing out immediately.
    GRACEFUL_SHUTDOWN_TIMEOUT = begin
        value = Integer(ENV.fetch('ONESWAP_GRACEFUL_SHUTDOWN_TIMEOUT', '900'), 10)
        value.between?(30, 7200) ? value : 900
    rescue ArgumentError, TypeError
        900
    end
    GRACEFUL_SHUTDOWN_POLL = 5

    def graceful_shutdown(timeout = GRACEFUL_SHUTDOWN_TIMEOUT, interval = GRACEFUL_SHUTDOWN_POLL)
        current = state
        unless [STATES[:RUNNING], STATES[:POWEROFF]].include?(current)
            @logger.error "Unrecognized source power state for #{@name}; refusing cutover shutdown"
            return false
        end

        if current == STATES[:RUNNING] && !vmwaretools?
            @logger.error "VMware Tools are not running in #{@name}; refusing a hard power-off for cutover"
            return false
        end

        # Do not ignore the provider's result or bypass this step on a retry
        # where the source is already off. Acknowledged autostart disable is
        # necessary but is not proof of HA fencing or exclusion of external
        # source starts; those remain controller-side requirements.
        unless disable_autostart == true
            @logger.error "ESXi did not acknowledge autostart disable for #{@name}; refusing cutover"
            return false
        end
        # The exit code alone is not proof: read the host autostart sequence
        # back and refuse unless this VM is provably not autostarted.
        unless @client.vm_autostart_disabled?(@id) == true
            @logger.error "ESXi autostart for #{@name} is not proven disabled after update; refusing cutover"
            return false
        end

        return poweroff? if current == STATES[:POWEROFF]

        unless @client.shutdown_vm(@id, true)
            @logger.error "Graceful guest shutdown request for #{@name} was rejected"
            return false
        end

        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
        loop do
            current = state
            if current == STATES[:POWEROFF]
                @logger.warn "VM #{@name} is powered off after graceful shutdown"
                return true
            end
            if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
                @logger.error "VM #{@name} did not power off within #{timeout}s (state=#{current.inspect}); " \
                              'not forcing power-off and not restarting the source'
                return false
            end
            sleep interval
        end
    end

    def start
        @client.start_vm(@id)
    end

    def create_snapshot(name = ESXi::Client.default_snapshot_name,
                        options = ESXi::Client.default_snapshot_options)
        @client.snapshot_vm(@id, name, options)
    end

    # TODO: Report document output with timers
    def live2kvm(target_dir)
        return false unless live2kvm_prepare(target_dir)

        live2kvm_commit(target_dir)
    end

    def live2kvm_prepare(target_dir)
        puts "Starting delta prepare for VM #{@name}."
        marker = File.join(live2kvm_transfer_dir(target_dir), 'oneswap-final-delta-apply.json')
        if File.exist?(marker) || File.symlink?(marker)
            @logger.error 'Ambiguous final delta apply exists; refusing destructive re-prepare'
            return false
        end
        unless ESXi::Client.verifiable_delta_path?(@vmx_file) && @client.delta_sha256_available?
            @logger.error 'Final delta path or SHA-256 capability unavailable; refusing prepare'
            return false
        end
        puts 'Running delta prepare prechecks...'
        return false unless live_storage_transfer_precheck
        unless vmwaretools?
            @logger.error 'VMware Tools unavailable; cannot prepare a quiesced warm migration with graceful cutover'
            return false
        end
        puts 'Delta prepare prechecks completed.'

        transfer_dir = live2kvm_transfer_dir(target_dir)
        puts "Cleaning previous delta work directories at #{transfer_dir}..."
        live_storage_transfer_cleanup(transfer_dir)

        results_dir = live2kvm_results_dir(target_dir)
        FileUtils.rm_r(results_dir) if Dir.exist?(results_dir)
        # The applied-delta manifest belongs to exactly one run.
        FileUtils.rm_f("#{results_dir}.manifest.json")
        puts 'Previous delta work directories cleaned.'

        puts "Creating premigrate snapshot for VM #{@name}..."
        @logger.info "Creating premigrate snapshot for VM #{@name}"
        t0 = Time.now
        snapshot_name = ESXi::Client.default_snapshot_name
        # Tools were checked before prepare. Do not silently downgrade a
        # rejected quiesced snapshot to a crash-consistent snapshot.
        snapshot_options = ESXi::Client.default_snapshot_options.merge({ :quiesce => true })

        if !create_snapshot(snapshot_name, snapshot_options)

            @logger.error 'Aborting live storage transfer due to failed snapshot creation'
            return false
        end
        puts "Snapshot created in #{format_elapsed(Time.now - t0)}."
        # Ownership of the staged-delta snapshot is its recorded ID (plus the
        # exact OneSwap description), never a name prefix.
        snapshot_id = owned_snapshot_id(snapshot_name)
        unless snapshot_id
            @logger.error 'Created snapshot could not be resolved to a unique OneSwap-owned ID; refusing to continue'
            return false
        end

        FileUtils.mkdir_p(transfer_dir) unless Dir.exist?(transfer_dir)
        if !@client.create_dir(@clone_dir)
            message = "Aborting live storage transfer. Cannot create remote clone directory #{@clone_dir}"
            @logger.error message
            return false
        end

        puts 'Reading VMX and detecting active disks...'
        t0 = Time.now
        vmx = refresh_vmx # snapshots created new active disks
        detected_disks = vmx && self.class.active_vmdks(vmx)
        if !detected_disks || detected_disks.empty?
            @logger.error 'Authoritative post-snapshot disk inventory unavailable; refusing to clone'
            return false
        end
        puts "Detected #{detected_disks.length} active disk(s) in #{format_elapsed(Time.now - t0)}."
        disks = []
        detected_disks.each do |disk|
            unless local_vmdk_name?(disk)
                @logger.error 'Unsupported active snapshot descriptor path; refusing to clone'
                return false
            end
            vmdk_data = vmdk_info(disk)
            parent_disk = vmdk_data && vmdk_data['parentFileNameHint']
            unless local_vmdk_name?(parent_disk)
                @logger.error 'Snapshot parent descriptor missing or unsafe; refusing to clone'
                return false
            end
            disk_name = disk.chomp('.vmdk')
            parent_disk_name = parent_disk.chomp('.vmdk')

            clone_source = storage_path(parent_disk)
            clone_target = "#{@clone_dir}/#{parent_disk}"

            puts "Cloning base disk on ESXi: #{parent_disk}..."
            t0 = Time.now
            if @client.clone_virtual_disk(clone_source, clone_target)
                puts "Cloned base disk #{parent_disk} in #{format_elapsed(Time.now - t0)}."
                disks << {
                    'active_snapshot_descriptor' => disk,
                    'active_snapshot_extent' => "#{disk_name}-sesparse.vmdk",
                    'parent_base_descriptor' => parent_disk,
                    'converted_raw_base_path' => "#{transfer_dir}/convert/#{parent_disk_name}.raw"
                }
                next
            end

            message = "failed disk #{parent_disk} clone"

            live_storage_transfer_cleanup(transfer_dir, message)
            return false
        end

        @logger.info "Transferring VM #{@name} storage to #{transfer_dir}"
        puts "Transferring base disk files to local work dir #{transfer_dir}..."
        t0 = Time.now
        if !@client.pull_files("#{@clone_dir}/*", transfer_dir)
            message = 'failed disk transfer'
            live_storage_transfer_cleanup(transfer_dir, message)
            return false
        end
        base_transfer_seconds = Time.now - t0
        # The baseline clone is static (the parent of the OneSwap snapshot);
        # every transferred file must match its ESXi-side SHA-256 and size
        # before it is converted. Baseline integrity is no longer assumed.
        base_manifest = verified_base_transfer(transfer_dir)
        unless base_manifest
            live_storage_transfer_cleanup(transfer_dir, 'baseline transfer integrity verification failed')
            return false
        end
        base_transfer_bytes = local_tree_size(transfer_dir)
        base_transfer_mib_s = mib_per_second(base_transfer_bytes, base_transfer_seconds)
        puts "Transferred base disk files in #{format_elapsed(base_transfer_seconds)}."

        cloned_vmdk_list = Dir.children(transfer_dir)

        convert_dir = "#{transfer_dir}/convert"
        Dir.mkdir(convert_dir) unless Dir.exist?(convert_dir)

        base_convert_seconds = 0.0
        base_convert_bytes = 0
        cloned_vmdk_list.each do |file|
            next if file.end_with?('-flat.vmdk')

            source = "#{transfer_dir}/#{file}"
            target = "#{convert_dir}/#{file.chomp('.vmdk')}.raw"
            format = 'raw'

            puts "Converting base disk to raw: #{file}..."
            t0 = Time.now
            if @client.convert_vmdk(source, target, format)
                elapsed = Time.now - t0
                base_convert_seconds += elapsed
                base_convert_bytes += File.size(target) if File.exist?(target)
                puts "Converted #{file} to raw in #{format_elapsed(elapsed)}."
                next
            end

            message = "failed disk #{source} conversion"
            live_storage_transfer_cleanup(transfer_dir, message)
            return false
        end
        base_convert_mib_s = mib_per_second(base_convert_bytes, base_convert_seconds)

        puts 'Writing prepared delta state...'
        state = {
            'vm_name' => @name,
            'vm_id' => @id,
            'vm_storage_path' => @vm_storage,
            'datastore_path' => "#{ESXi::Client::DATASTORES_PATH}/#{@datastore}",
            'snapshot_name' => snapshot_name,
            'snapshot_id' => snapshot_id,
            'phase' => 'PREPARED',
            'sync_round' => 0,
            'base_manifest' => base_manifest,
            'transfer_dir' => transfer_dir,
            'convert_dir' => convert_dir,
            'results_dir' => results_dir,
            'clone_dir' => @clone_dir,
            # Delta size is only a point-in-time value while the VM keeps running;
            # it can continue growing until the final commit phase shuts it down.
            'delta_size_bytes' => nil,
            'base_transfer_bytes' => base_transfer_bytes,
            'base_transfer_seconds' => base_transfer_seconds,
            'base_transfer_mib_s' => base_transfer_mib_s,
            'base_convert_bytes' => base_convert_bytes,
            'base_convert_seconds' => base_convert_seconds,
            'base_convert_mib_s' => base_convert_mib_s,
            'disks' => disks
        }
        if !write_live2kvm_state(target_dir, state)
            message = 'failed to persist delta migration state'
            live_storage_transfer_cleanup(transfer_dir, message)
            return false
        end
        puts "Prepared delta state written to #{live2kvm_state_file(target_dir)}."

        state
    end

    def live2kvm_commit(target_dir)
        state = read_live2kvm_state(target_dir)
        return false unless state

        # The prepared state must bind this VM and this exact work directory.
        # A prior apply marker means the raw bases may already have changed:
        # never replay sesparse against an ambiguous partially applied base.
        unless prepared_delta_binding?(target_dir, state)
            @logger.error 'Final delta state is unbound; operator reconciliation required'
            return false
        end
        transfer_dir = state['transfer_dir']
        convert_dir = state['convert_dir']
        results_dir = state['results_dir']
        @clone_dir = state['clone_dir']
        marker = File.join(transfer_dir, 'oneswap-final-delta-apply.json')
        if File.exist?(marker) || File.symlink?(marker)
            @logger.error 'Ambiguous prior delta apply; operator reconciliation required'
            return false
        end
        files = final_delta_file_plan(state)
        unless files && @client.delta_sha256_available?
            @logger.error 'Final delta paths or remote SHA-256 capability are unavailable; refusing shutdown'
            return false
        end

        t0 = Time.now
        @logger.warn "Gracefully shutting down VM #{@name}. Downtime begins"
        unless graceful_shutdown && poweroff?
            @logger.error "VM #{@name} is not confirmed powered off; preserving prepared state for reconciliation"
            return false
        end

        # The snapshot mapping recorded at prepare must still describe the
        # source VM after shutdown, not an intervening snapshot/reconfiguration.
        vmx = refresh_vmx
        expected_disks = state['disks'].map { |disk| disk['active_snapshot_descriptor'] }
        unless vmx && self.class.active_vmdks(vmx).sort == expected_disks.sort && poweroff?
            @logger.error 'Source snapshot mapping changed since prepare; preserving state'
            return false
        end

        # Copy and verify ALL descriptors and extents before modifying any
        # prepared raw disk. The source hash and size must be stable across
        # the transfer, and the local file must match both.
        manifest = []
        files.each do |file|
            receipt = verified_final_delta_file(file, transfer_dir)
            unless receipt
                @logger.error "Final delta verification failed for #{file}; preserving source and prepared state"
                return false
            end
            manifest << receipt
        end
        unless poweroff? && final_delta_manifest_valid?(manifest, transfer_dir) &&
               final_delta_parent_bindings_valid?(state)
            @logger.error 'Final delta manifest changed or source is not off; refusing apply'
            return false
        end

        # Durably mark the apply boundary BEFORE its first irreversible raw
        # write. A crash or failed apply leaves the marker and all files in
        # place; the next commit refuses automatic replay. This is not a
        # mid-apply resume protocol.
        # Phases recorded in the marker (fsynced before each step):
        # APPLYING -> MORPHING -> PUBLISHED. Any marker blocks automatic
        # re-run of commit, prepare, sync and cleanup: sesparse apply and
        # virt-v2v-in-place are never replayed onto a possibly partly
        # modified base (operator reconciliation only).
        marker_record = {'schema' => 2, 'phase' => 'APPLYING', 'vm_id' => @id, 'vm_storage_path' => @vm_storage,
                         'snapshot_name' => state['snapshot_name'], 'snapshot_id' => state['snapshot_id'],
                         'sync_round' => state['sync_round'].to_i, 'files' => manifest}
        begin
            File.open(marker, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |f|
                f.write(JSON.generate(marker_record))
                f.flush
                f.fsync
            end
            File.open(transfer_dir, File::RDONLY) { |dir| dir.fsync }
        rescue StandardError => e
            @logger.error "Unable to persist exclusive final delta apply boundary: #{e.class}"
            return false
        end

        state['disks'].each do |disk_data|
            snapshot = File.join(transfer_dir, disk_data['active_snapshot_extent'])
            parent = disk_data['converted_raw_base_path']
            disk_names = [disk_data['active_snapshot_descriptor'], disk_data['active_snapshot_extent']]
            disk_manifest = manifest.select { |entry| disk_names.include?(entry['name']) }
            unless poweroff? && disk_manifest.length == 2 && final_delta_manifest_valid?(disk_manifest, transfer_dir) &&
                   @client.apply_vmdk_snapshot_to_raw(snapshot, parent)
                @logger.error "Final delta apply failed or is uncertain for #{snapshot}; preserving marker and state"
                return false
            end
        end

        marker_record['phase'] = 'MORPHING'
        unless write_json_durable(marker, marker_record)
            @logger.error 'Unable to record MORPHING phase; preserving marker for reconciliation'
            return false
        end

        converted_disks = state['disks'].map { |disk| File.basename(disk['converted_raw_base_path']) }
        os_morph_seconds = 0.0
        os_morph_disks_tried = 0
        converted_disks.each do |disk|
            root_disk_path = "#{convert_dir}/#{disk}"

            t_os_morph = Time.now
            os_morph_disks_tried += 1
            if @client.os_morph(root_disk_path, VIRT_V2V_OPTIONS_EXTRA)
                os_morph_seconds += Time.now - t_os_morph
                break
            end
            os_morph_seconds += Time.now - t_os_morph

            if converted_disks.last != disk
                @logger.warn "Failed to morph OS on disk #{disk}"
                @logger.info 'Trying next disk as root device conversion target'
                next
            end

            message = "Failed to morph OS for VM #{@name}"
            @logger.error message
            return false
        end

        unless poweroff?
            @logger.error 'Source power state changed before publishing converted disks; preserving apply marker'
            return false
        end
        FileUtils.mv(convert_dir, results_dir)
        # Durable evidence of exactly which verified delta bytes were applied,
        # kept beside (not inside) the published disk directory, which is
        # imported file-by-file.
        marker_record['phase'] = 'PUBLISHED'
        marker_record['results_dir'] = results_dir
        unless write_json_durable("#{results_dir}.manifest.json", marker_record) &&
               write_json_durable(marker, marker_record)
            @logger.error 'Unable to persist the final delta manifest; retaining marker for reconciliation'
            return false
        end
        write_live2kvm_metrics(target_dir, {
                                   'delta_os_morph_seconds' => os_morph_seconds,
                                   'delta_os_morph_disks_tried' => os_morph_disks_tried
                               })

        t_downtime = Time.now - t0
        t_downtime_formatted = Time.at(t_downtime).utc.strftime("%M:%S")

        @logger.info "Migrated VM #{@name} to KVM with downtime #{t_downtime_formatted}. VM disks at #{results_dir}"
        @logger.info "VM disks at #{results_dir}"

        state_file = live2kvm_state_file(target_dir)
        snapshot_removed = cleanup_snapshot(state)
        vmx_verified = verify_vmx_base_disks(state, state_file)
        if !snapshot_removed || !vmx_verified
            snapshot_name = state['snapshot_name']
            @logger.error "Snapshot cleanup unverified for #{snapshot_name}; retaining apply marker and converted disks at #{results_dir}"
            return false
        end

        live_storage_transfer_cleanup(transfer_dir)

        results_dir
    end

    def live2kvm_current_delta_size_bytes(target_dir)
        info = live2kvm_current_delta_size(target_dir)
        info && info[:bytes]
    end

    def live2kvm_current_delta_size(target_dir)
        state = read_live2kvm_state(target_dir)
        return nil unless state

        disks = state['disks']
        return nil unless disks.is_a?(Array) && !disks.empty?
        vm_storage_path = state['vm_storage_path']
        return nil if vm_storage_path.to_s.empty?

        total = 0
        paths = []
        disks.each do |disk_data|
            extent = disk_data['active_snapshot_extent']
            raise 'prepared state is missing active snapshot extent' if extent.to_s.empty?

            # This is a point-in-time value. While the VM keeps running after
            # prepare, snapshot delta extents can continue to grow.
            path = "#{vm_storage_path}/#{extent}"
            @logger.debug "Reading live snapshot delta size from #{path}"
            size = @client.file_size_bytes(path)
            raise "unable to read live snapshot extent size for #{path}" if size.nil?

            paths << path
            total += size
        end

        state['current_delta_size_bytes'] = total
        state['current_delta_size_refreshed_at'] = Time.now.utc.iso8601
        write_live2kvm_state(target_dir, state)

        {
            :bytes => total,
            :source => 'refreshed from ESXi snapshot extent',
            :paths => paths,
            :refreshed => true
        }
    rescue StandardError => e
        @logger.warn "Unable to refresh live snapshot delta size: #{e.message}"
        stored = state && state['delta_size_bytes'].to_i
        return nil unless stored && stored > 0

        {
            :bytes => stored,
            :source => 'stored prepare-time delta size',
            :paths => [],
            :refreshed => false,
            :warning => 'Warning: unable to refresh live snapshot delta size from ESXi; using stored prepare-time value.'
        }
    end

    def live2kvm_state(target_dir)
        read_live2kvm_state(target_dir)
    end

    def live2kvm_cleanup(target_dir)
        puts "Cleaning prepared delta migration for VM #{@name}"
        marker = File.join(live2kvm_transfer_dir(target_dir), 'oneswap-final-delta-apply.json')
        if File.exist?(marker) || File.symlink?(marker)
            @logger.error 'Ambiguous final delta apply exists; refusing automatic cleanup'
            return false
        end
        state = read_live2kvm_state(target_dir)
        if state.nil?
            puts "No prepared delta state found at #{live2kvm_state_file(target_dir)}."
            return cleanup_leftover_oneswap_snapshots(live2kvm_state_file(target_dir))
        end

        cleanup_snapshot(state)
        cleanup_clone_dir(state)
        cleanup_local_state(target_dir, state)

        puts 'Delta prepare cleanup completed.'
        true
    end

    def disable_autostart
        @client.disable_vm_autostart(@id)
    end

    def refresh_vmx
        @logger.info "Reading vmx file #{@vmx_file}"
        # A failed copy must not make an empty or stale VMX authoritative.
        @vmx = {}
        vmx = read_vmware_descriptor(@vmx_file)
        return nil unless vmx && !self.class.active_vmdks(vmx).empty?

        @vmx = vmx
    end

    def vmdk_info(fileName)
        return nil unless local_vmdk_name?(fileName)

        read_vmware_descriptor(storage_path(fileName))
    end

    # Output based on vim-cmd vmsvc/power.getstate $vmid
    def state
        @client.vm_state(@id)
    end

    def running?
        state == STATES[:RUNNING]
    end

    def poweroff?
        state == STATES[:POWEROFF]
    end

    def vmwaretools?
        summary = load_summary

        summary.is_a?(String) &&
            summary.include?('toolsStatus = "toolsOk"') &&
            summary.include?('toolsRunningStatus = "guestToolsRunning"')
    end

    def load_summary
        @summary = @client.vm_summary(@id)

        if !@summary.is_a?(String) || @summary.empty?
            message = "Failed to read VM #{@name} summary"
            @logger.error message
            return
        end

        @summary
    end

    def active_disks
        return [] if @vmx.empty? && !refresh_vmx

        disks = self.class.active_vmdks(@vmx)
        @logger.info("VM #{@name} has the following active disks: #{disks}")
        @disks = disks

        disks
    end

    private

    def local_vmdk_name?(name)
        name.is_a?(String) && name.match?(/\A[A-Za-z0-9_.-]+\.vmdk\z/) &&
            ESXi::Client.verifiable_delta_path?(storage_path(name))
    end

    def read_vmware_descriptor(source)
        return nil unless ESXi::Client.verifiable_delta_path?(source)

        Tempfile.create(['oneswap-descriptor-', '.tmp']) do |file|
            path = file.path
            file.close
            return nil unless @client.pull_files(source, Shellwords.escape(path))

            info = File.lstat(path)
            return nil unless info.file? && !info.symlink? && info.size.positive? && info.size <= 1024 * 1024

            descriptor = ESXi::Client.parse_vmware_file(path)
            return descriptor unless descriptor.empty?
        end
        nil
    rescue StandardError => e
        @logger.error "Unable to read VMware descriptor: #{e.class}"
        nil
    end

    def prepared_delta_binding?(target_dir, state)
        return false unless state.is_a?(Hash) && state['vm_name'] == @name &&
                            state['vm_id'] == @id &&
                            state['vm_storage_path'] == @vm_storage &&
                            state['transfer_dir'] == live2kvm_transfer_dir(target_dir) &&
                            state['convert_dir'] == File.join(state['transfer_dir'], 'convert') &&
                            state['results_dir'] == live2kvm_results_dir(target_dir) &&
                            !File.exist?(state['results_dir']) && !File.symlink?(state['results_dir']) &&
                            ESXi::Client.verifiable_delta_path?(@vmx_file) &&
                            state['clone_dir'] == "#{@vm_storage}/vmkfstools_output" &&
                            state['snapshot_name'].is_a?(String) && !state['snapshot_name'].empty?

        [state['transfer_dir'], state['convert_dir']].all? do |path|
            info = File.lstat(path)
            path.match?(/\A\/[A-Za-z0-9_./-]+\z/) && File.expand_path(path) == path &&
                info.directory? && !info.symlink? && (info.mode & 0o022).zero?
        end
    rescue StandardError
        false
    end

    def final_delta_file_plan(state)
        disks = state['disks']
        return nil unless disks.is_a?(Array) && !disks.empty?

        names = []
        parents = []
        disks.each do |disk|
            return nil unless disk.is_a?(Hash)

            descriptor = disk['active_snapshot_descriptor']
            extent = disk['active_snapshot_extent']
            base = disk['parent_base_descriptor']
            return nil unless [descriptor, extent, base].all? { |name|
                name.is_a?(String) && name.match?(/\A[A-Za-z0-9_.-]+\.vmdk\z/) &&
                    ESXi::Client.verifiable_delta_path?(storage_path(name))
            }
            return nil unless extent == "#{descriptor.chomp('.vmdk')}-sesparse.vmdk"

            parent = disk['converted_raw_base_path']
            return nil unless parent == File.join(state['convert_dir'], "#{base.chomp('.vmdk')}.raw")

            info = File.lstat(parent)
            return nil unless info.file? && !info.symlink? && info.size.positive? && info.nlink == 1
            names.concat([descriptor, extent])
            parents << parent
        end
        return nil unless names.uniq.length == names.length && parents.uniq.length == parents.length
        return nil unless Dir.children(state['convert_dir']).sort == parents.map { |path| File.basename(path) }.sort

        names
    rescue StandardError
        nil
    end

    def verified_final_delta_file(name, transfer_dir)
        source = storage_path(name)
        return nil unless ESXi::Client.verifiable_delta_path?(source) && poweroff?

        before_hash = @client.delta_file_sha256(source)
        before_size = @client.file_size_bytes(source)
        return nil unless before_hash && before_size && before_size.positive?

        Tempfile.create(['.oneswap-delta-', '.part'], transfer_dir) do |part|
            part_path = part.path
            part.close
            return nil unless @client.pull_files(source, Shellwords.escape(part_path))

            info = File.lstat(part_path)
            return nil unless info.file? && !info.symlink? && info.nlink == 1 && info.size == before_size
            return nil unless Digest::SHA256.file(part_path).hexdigest == before_hash
            return nil unless poweroff? && @client.file_size_bytes(source) == before_size &&
                              @client.delta_file_sha256(source) == before_hash && poweroff?

            # Publish only a fully verified file. Reject pre-existing nonregular
            # destinations; the directory and operation own the final basename.
            target = File.join(transfer_dir, name)
            if File.exist?(target) || File.symlink?(target)
                previous = File.lstat(target)
                return nil unless previous.file? && !previous.symlink? && previous.nlink == 1
            end
            File.chmod(0o600, part_path)
            File.open(part_path, File::RDONLY) { |f| f.fsync }
            File.rename(part_path, target)
            File.open(transfer_dir, File::RDONLY) { |dir| dir.fsync }
        end
        {'name' => name, 'bytes' => before_size, 'sha256' => before_hash}
    rescue StandardError => e
        @logger.error "Final delta verification error: #{e.class}"
        nil
    end

    def final_delta_parent_bindings_valid?(state)
        state['disks'].all? do |disk|
            path = File.join(state['transfer_dir'], disk['active_snapshot_descriptor'])
            # Descriptors must name the exact prepared base and snapshot extent.
            # Bound descriptor reads to one MiB; the data extent is separate.
            next false if File.size(path) > 1024 * 1024

            raw = File.binread(path)
            parents = raw.scan(/^\s*parentFileNameHint\s*=\s*"([^"\r\n]+)"\s*$/)
            extents = raw.scan(/^\s*RW\s+\d+\s+SESPARSE\s+"([^"\r\n]+)"\s*$/i)
            parents == [[disk['parent_base_descriptor']]] &&
                extents == [[disk['active_snapshot_extent']]]
        end
    rescue StandardError
        false
    end

    def final_delta_manifest_valid?(manifest, transfer_dir)
        !manifest.empty? && manifest.all? do |entry|
            path = File.join(transfer_dir, entry.fetch('name'))
            info = File.lstat(path)
            info.file? && !info.symlink? && info.nlink == 1 && info.size == entry.fetch('bytes') &&
                Digest::SHA256.file(path).hexdigest == entry.fetch('sha256')
        end
    rescue StandardError
        false
    end

    # Resolve a freshly created, uniquely named snapshot to its ID and prove
    # it carries the exact OneSwap description.
    def owned_snapshot_id(snapshot_name)
        matches = @client.snapshots(@id).select { |snap| snap[:name].to_s == snapshot_name.to_s }
        return nil unless matches.length == 1 && oneswap_snapshot?(matches.first)

        matches.first[:id]
    end

    # The recorded snapshot ID must still carry the recorded name and the
    # OneSwap description. nil: no such snapshot (already removed);
    # :mismatch: the ID now belongs to something else. Legacy states without
    # an ID fall back to the exact unique name plus description.
    def recorded_owned_snapshot_id(state)
        snapshots = @client.snapshots(@id)
        recorded = state['snapshot_id'].to_s
        if recorded.empty?
            matches = snapshots.select { |snap| snap[:name].to_s == state['snapshot_name'].to_s }
            return nil if matches.empty?
            return :mismatch unless matches.length == 1 && oneswap_snapshot?(matches.first)

            return matches.first[:id]
        end
        snap = snapshots.find { |candidate| candidate[:id].to_s == recorded }
        return nil unless snap
        return :mismatch unless snap[:name].to_s == state['snapshot_name'].to_s && oneswap_snapshot?(snap)

        snap[:id]
    end

    def verified_base_transfer(transfer_dir)
        manifest = []
        Dir.children(transfer_dir).sort.each do |name|
            next if name == 'convert'

            path = File.join(transfer_dir, name)
            info = File.lstat(path)
            return nil unless info.file? && !info.symlink? && name.match?(/\A[A-Za-z0-9_.-]+\z/)

            remote = "#{@clone_dir}/#{name}"
            expected = @client.delta_file_sha256(remote)
            size = @client.file_size_bytes(remote)
            unless expected && size == info.size && Digest::SHA256.file(path).hexdigest == expected
                @logger.error "Baseline transfer verification failed for #{name}"
                return nil
            end
            manifest << {'name' => name, 'bytes' => info.size, 'sha256' => expected}
        end
        manifest.empty? ? nil : manifest
    rescue StandardError => e
        @logger.error "Baseline transfer verification error: #{e.class}"
        nil
    end

    def write_json_durable(path, value)
        dir = File.dirname(path)
        return false if File.symlink?(path)

        Tempfile.create(['.oneswap-', '.json'], dir) do |file|
            file.write(JSON.generate(value))
            file.flush
            file.fsync
            tmp_path = file.path
            file.close
            File.chmod(0o600, tmp_path)
            File.rename(tmp_path, path)
            File.open(dir, File::RDONLY) { |directory| directory.fsync }
        end
        true
    rescue StandardError => e
        @logger.error "Durable record write failed: #{e.class}"
        false
    end

    def live2kvm_transfer_dir(target_dir)
        "#{target_dir}/esxi_client-#{@name}"
    end

    def live2kvm_results_dir(target_dir)
        "#{target_dir}/esxi2kvm-#{@name}"
    end

    def live2kvm_state_file(target_dir)
        "#{live2kvm_transfer_dir(target_dir)}/oneswap-delta-state.yaml"
    end

    def live2kvm_metrics_file(target_dir)
        "#{target_dir}/oneswap-metrics.yaml"
    end

    def write_live2kvm_state(target_dir, state)
        path = live2kvm_state_file(target_dir)
        dir = File.dirname(path)
        info = File.lstat(dir)
        return false unless info.directory? && !info.symlink? && (info.mode & 0o022).zero?
        return false if File.symlink?(path)

        # A partially written state must never replace a usable checkpoint.
        Tempfile.create(['.oneswap-state-', '.yaml'], dir) do |file|
            file.write(state.to_yaml)
            file.flush
            file.fsync
            tmp_path = file.path
            file.close
            File.rename(tmp_path, path)
            File.open(dir, File::RDONLY) { |directory| directory.fsync }
        end
        true
    rescue StandardError => e
        @logger.error "Failed to write delta migration state: #{e.message}"
        false
    end

    def read_live2kvm_state(target_dir)
        state_file = live2kvm_state_file(target_dir)
        if !File.exist?(state_file)
            @logger.error "Delta migration state file not found at #{state_file}"
            return nil
        end

        YAML.load_file(state_file)
    rescue StandardError => e
        @logger.error "Failed to read delta migration state: #{e.message}"
        nil
    end

    def write_live2kvm_metrics(target_dir, metrics)
        current = if File.exist?(live2kvm_metrics_file(target_dir))
                      YAML.load_file(live2kvm_metrics_file(target_dir)) || {}
                  else
                      {}
                  end
        File.write(live2kvm_metrics_file(target_dir), current.merge(metrics).to_yaml)
    rescue StandardError => e
        @logger.warn "Failed to write delta migration metrics: #{e.message}"
    end

    def format_elapsed(seconds)
        "#{seconds.round(2)}s"
    end

    def local_tree_size(path)
        Dir.glob("#{path}/**/*", File::FNM_DOTMATCH).sum do |file|
            File.file?(file) ? File.size(file) : 0
        end
    end

    def mib_per_second(bytes, seconds)
        return nil if bytes.to_i <= 0 || seconds.to_f <= 0

        (bytes.to_f / (1024 * 1024)) / seconds.to_f
    end

    def cleanup_snapshot(state)
        snapshot_name = state['snapshot_name']
        if snapshot_name.to_s.empty?
            puts 'Snapshot name is missing from prepared state; automatic snapshot cleanup is unavailable.'
            return false
        end

        puts "Removing VMware snapshot #{snapshot_name}..."
        snapshot_id = recorded_owned_snapshot_id(state)
        if snapshot_id == :mismatch
            puts "Warning: recorded snapshot #{state['snapshot_id']} is not the OneSwap-owned snapshot #{snapshot_name}; not removing it."
            return false
        end
        if snapshot_id.nil?
            puts "Warning: VMware snapshot #{snapshot_name} was not found; continuing cleanup."
            return true
        end

        if @client.remove_snapshot_vm(@id, snapshot_id)
            puts "Removed VMware snapshot #{snapshot_name}."
            return true
        else
            puts "Warning: failed to remove VMware snapshot #{snapshot_name}; continuing cleanup."
            return false
        end
    end

    def cleanup_leftover_oneswap_snapshots(state_file)
        snapshots = @client.snapshots(@id).select {|snapshot| oneswap_snapshot?(snapshot) }
        if snapshots.empty?
            puts "Warning: no snapshots with a OneSwap marker were found for VM #{@name}; not removing any snapshots without prepared state."
            return true
        end

        all_removed = true
        snapshots.each do |snapshot|
            snapshot_info = "#{snapshot[:name]} (id #{snapshot[:id]}, description: #{snapshot[:description]})"
            puts "Removing leftover OneSwap snapshot #{snapshot_info}..."
            if @client.remove_snapshot_vm(@id, snapshot[:id])
                puts "Removed leftover OneSwap snapshot #{snapshot_info}."
            else
                all_removed = false
                puts "Warning: failed to remove leftover OneSwap snapshot for VM #{@name}: #{snapshot_info}."
            end
        end

        vmx_verified = verify_vmx_base_disks({}, state_file)
        if all_removed && vmx_verified
            puts 'Leftover OneSwap snapshot cleanup completed.'
            return true
        end

        puts "Warning: leftover OneSwap snapshot cleanup for VM #{@name} did not fully complete."
        false
    end

    def oneswap_snapshot?(snapshot)
        # Exact OneSwap description only; a user snapshot merely named
        # "OneSwap ..." is never treated as OneSwap-owned.
        snapshot[:description].to_s == ESXi::Client.default_snapshot_options[:description]
    end

    def verify_vmx_base_disks(state, state_file)
        snapshot_disks = state['disks'].to_a.map {|disk| disk['active_snapshot_descriptor'] }.compact
        still_active = []

        12.times do |attempt|
            vmx = refresh_vmx
            unless vmx
                sleep 5 if attempt < 11
                next
            end
            active_disks = self.class.active_vmdks(vmx)
            expected_bases = state['disks'].to_a.map { |disk| disk['parent_base_descriptor'] }.compact
            if !expected_bases.empty? && active_disks.sort != expected_bases.sort
                still_active = active_disks
                sleep 5 if attempt < 11
                next
            end
            still_active = active_disks & snapshot_disks
            still_active += active_disks.select {|disk| snapshot_descriptor?(disk) }
            still_active.uniq!
            if still_active.empty?
                puts 'Verified VMX disk backing no longer points to the OneSwap snapshot descriptor.'
                return true
            end

            sleep 5 if attempt < 11
        end

        puts "Warning: VMX still points to snapshot descriptor(s): #{still_active.join(', ')}."
        puts "Warning: prepared state was #{state_file}."
        false
    rescue StandardError => e
        puts "Warning: unable to verify VMX disk backing after snapshot cleanup: #{e.message}."
        puts "Warning: prepared state was #{state_file}."
        false
    end

    def snapshot_descriptor?(disk)
        disk.to_s =~ /-\d{6}\.vmdk$/
    end

    def cleanup_clone_dir(state)
        clone_dir = state['clone_dir'] || @clone_dir
        if clone_dir.to_s.empty? || !clone_dir.start_with?(ESXi::Client::DATASTORES_PATH)
            puts 'Warning: ESXi clone directory is missing or unsafe; skipping remote clone cleanup.'
            return
        end

        puts "Removing ESXi clone directory #{clone_dir}..."
        if @client.remove_files(clone_dir)
            puts "Removed ESXi clone directory #{clone_dir}."
        else
            puts "Warning: failed to remove ESXi clone directory #{clone_dir}; continuing cleanup."
        end
    end

    def cleanup_local_state(target_dir, state)
        transfer_dir = state['transfer_dir']
        expected_dir = live2kvm_transfer_dir(target_dir)
        if transfer_dir != expected_dir
            puts "Warning: prepared state path #{transfer_dir} does not match expected #{expected_dir}; skipping local cleanup."
            return
        end

        puts "Removing local prepared state #{transfer_dir}..."
        if Dir.exist?(transfer_dir)
            FileUtils.remove_dir(transfer_dir)
            puts "Removed local prepared state #{transfer_dir}."
        else
            puts "Warning: local prepared state #{transfer_dir} is already gone."
        end
    end

    def live_storage_transfer_precheck
        if !running?
            message = "Cannot perform live storage transfer on a non #{STATES[:RUNNING]} VM"
            @logger.error message

            return false
        end

        ['sesparse', 'qemu-img'].each do |cmd|
            next if ESXi::Client.command_exists?(cmd)

            message = "command #{cmd} is needed for live storage transfer"
            @logger.error message
            return false
        end

        true
    end

    def live_storage_transfer_cleanup(transfer_dir, reason = nil)
        @logger.error "Aborting live storage transfer due to #{reason}" if reason

        @logger.info "Cleaning disk clone directory on ESXi host at #{@clone_dir}"
        @client.remove_files(@clone_dir)

        @logger.info "Cleaning local transfer directory at #{transfer_dir}"
        FileUtils.remove_dir(transfer_dir) if Dir.exist?(transfer_dir)
    end

    #
    # FileSystem path of a disk name
    #
    # @param [String] fileName disk name
    #
    # @return [String] Path prefixed with datastore path
    #
    def storage_path(fileName)
        "#{@vm_storage}/#{fileName}"
    end

    def self.active_vmdks(vmx_data)
        vmdks = []

        # Match example
        # scsi0:0.fileName = "alma9-clone_17-000003.vmdk"
        # scsi0:1.fileName = "alma9-clone-000003.vmdk"
        vmx_data.each do |key, value|
            if key =~ /^(scsi|ide|sata)\d+:\d+\.fileName$/
                if value.is_a?(Array)
                    value.each {|v| vmdks << v }
                else
                    vmdks << value
                end
            end
        end

        vmdks.uniq
    end

    def self.validate_vm_info(vm_info)
        raise ArgumentError, "#{vm_info.class} is not a #{Hash}" unless vm_info.is_a?(Hash)

        VM_INFO_KEYS.each do |k|
            raise ArgumentError, "Missing VM information #{k} on #{vm_info}" unless vm_info.key?(k)
        end

        true
    end

end
